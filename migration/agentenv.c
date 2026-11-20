/*
 * AgentENV durable pause/resume support.
 *
 * AgentENV keeps guest RAM in an OverlayBD memory image rather than in the
 * migration stream:
 *
 *  - `migrate` skips guest main RAM (see migrate_ram_is_ignored()), so the
 *    resulting file only carries CPU and device state.
 *  - `dirty-memory-ranges` reports which guest RAM pages were written since
 *    this process booted the guest, or since the last `restore`.
 *  - `restore` loads such a state-only file into a process whose guest RAM is
 *    a private (copy-on-write) mapping of the memory image:
 *      -object memory-backend-file,id=mem,mem-path=IMAGE,size=N,
 *              share=off,readonly=on,rom=off
 *      -machine q35,memory-backend=mem
 *
 * Dirty tracking reuses the migration dirty bitmap: a dedicated global dirty
 * flag keeps KVM dirty logging on for the life of the process, so the
 * DIRTY_MEMORY_MIGRATION bits of guest RAM accumulate every guest and QEMU
 * write. Migration never clears them because guest RAM is ignored there.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bitops.h"
#include "qemu/madvise.h"
#include "qemu/yank.h"
#include "block/block.h"
#include "qemu/main-loop.h"
#include "qemu/notify.h"
#include "qapi/error.h"
#include "qapi/util.h"
#include "qapi/qapi-commands-migration.h"
#include "io/channel-file.h"
#include "exec/target_page.h"
#include "hw/core/boards.h"
#include "system/memory.h"
#include "system/physmem.h"
#include "system/ramblock.h"
#include "system/runstate.h"
#include "system/system.h"
#include "migration.h"
#include "qemu-file.h"
#include "savevm.h"
#include "agentenv.h"

static bool tracking;

static RAMBlock *guest_ram(void)
{
    if (!current_machine || !current_machine->ram) {
        return NULL;
    }
    return current_machine->ram->ram_block;
}

bool agentenv_is_guest_ram(RAMBlock *block)
{
    return block && block == guest_ram();
}

/*
 * Forget every write recorded so far. Pull KVM's log first: the clear below
 * only write-protects pages QEMU has already synced. KVM must not use
 * KVM_DIRTY_LOG_INITIALLY_SET (see kvm-all.c), or memslots recreated after
 * this point would report every page dirty.
 */
static void reset_dirty_pages(RAMBlock *block)
{
    memory_global_dirty_log_sync(false);
    physical_memory_test_and_clear_dirty(block->offset, block->used_length,
                                         DIRTY_MEMORY_MIGRATION, NULL);
}

/*
 * Runs before the boot reset copies ROMs and firmware tables into RAM, so
 * those writes are tracked: a fresh guest's memory image starts empty.
 */
static void agentenv_machine_ready(Notifier *notifier, void *data)
{
    RAMBlock *block = guest_ram();

    if (!block) {
        return;
    }
    memory_global_dirty_log_start(GLOBAL_DIRTY_AGENTENV, &error_fatal);
    tracking = true;
    reset_dirty_pages(block);
}

static Notifier machine_ready_notifier = {
    .notify = agentenv_machine_ready,
};

void agentenv_init(void)
{
    qemu_add_machine_init_done_notifier(&machine_ready_notifier);
}

static RAMBlock *stopped_guest_ram(const char *command, Error **errp)
{
    RAMBlock *block = guest_ram();

    if (runstate_is_running()) {
        error_setg(errp, "%s requires a stopped VM", command);
        return NULL;
    }
    if (!block || !tracking) {
        error_setg(errp, "guest RAM dirty tracking is not active");
        return NULL;
    }
    return block;
}

DirtyMemoryRanges *qmp_dirty_memory_ranges(Error **errp)
{
    RAMBlock *block = stopped_guest_ram("dirty-memory-ranges", errp);
    DirtyMemoryRanges *result;
    DirtyMemoryRangeList **tail;
    DirtyMemoryBlocks *blocks;
    uint64_t page_size = qemu_target_page_size();
    unsigned long first, pages, page;

    if (!block) {
        return NULL;
    }
    /*
     * Pull KVM's log into the migration bitmap without clearing either: a
     * failed pause resumes the guest, and the next call must still report
     * these pages.
     */
    memory_global_dirty_log_sync(true);

    result = g_new0(DirtyMemoryRanges, 1);
    result->memory_size = block->used_length;
    result->page_size = page_size;
    tail = &result->ranges;

    first = block->offset >> TARGET_PAGE_BITS;
    pages = block->used_length >> TARGET_PAGE_BITS;
    page = 0;
    WITH_RCU_READ_LOCK_GUARD() {
        blocks = qatomic_rcu_read(&ram_list.dirty_memory[DIRTY_MEMORY_MIGRATION]);
#define DIRTY(p) test_bit(((first + (p)) % DIRTY_MEMORY_BLOCK_SIZE), \
        blocks->blocks[(first + (p)) / DIRTY_MEMORY_BLOCK_SIZE])
        while (page < pages) {
            unsigned long start;
            DirtyMemoryRange *range;

            if (!DIRTY(page)) {
                page++;
                continue;
            }
            start = page;
            while (page < pages && DIRTY(page)) {
                page++;
            }
            range = g_new0(DirtyMemoryRange, 1);
            range->base_host_virt_addr =
                (uint64_t)(uintptr_t)block->host + start * page_size;
            range->image_offset = start * page_size;
            range->length = (page - start) * page_size;
            QAPI_LIST_APPEND(tail, range);
        }
#undef DIRTY
    }
    return result;
}

void qmp_restore(const char *vm_state, Error **errp)
{
    ERRP_GUARD();
    RAMBlock *block = stopped_guest_ram("restore", errp);
    MigrationIncomingState *mis = migration_incoming_get_current();
    QIOChannelFile *ioc;
    QEMUFile *f;
    int ret;

    if (!block) {
        return;
    }
    if (block->fd < 0 || qemu_ram_is_shared(block)) {
        error_setg(errp, "restore requires guest RAM to be a private mapping "
                   "of the memory image (memory-backend-file, share=off)");
        return;
    }

    /*
     * Writes from here on belong to the restored guest. Drop the private
     * copies made since boot (reset-time ROM copies and the like) so every
     * page reads from the memory image again.
     */
    reset_dirty_pages(block);
    if (qemu_madvise(block->host, block->used_length, QEMU_MADV_DONTNEED)) {
        error_setg_errno(errp, errno, "discard boot-time guest RAM");
        return;
    }

    ioc = qio_channel_file_new_path(vm_state, O_RDONLY | O_BINARY, 0, errp);
    if (!ioc) {
        return;
    }
    /* migration_incoming_state_destroy() unregisters this instance. */
    if (!yank_register_instance(MIGRATION_YANK_INSTANCE, errp)) {
        object_unref(OBJECT(ioc));
        return;
    }
    qio_channel_set_name(QIO_CHANNEL(ioc), "agentenv-restore");
    f = qemu_file_new_input(QIO_CHANNEL(ioc));
    object_unref(OBJECT(ioc));

    bdrv_drain_all_begin();
    mis->from_src_file = f;
    ret = qemu_loadvm_state(f, errp);
    migration_incoming_state_destroy();
    bdrv_drain_all_end();
    if (ret < 0) {
        error_prepend(errp, "restore %s: ", vm_state);
    }
}
