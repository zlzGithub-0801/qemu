/*
 * AgentENV durable pause/resume support.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef QEMU_MIGRATION_AGENTENV_H
#define QEMU_MIGRATION_AGENTENV_H

#include "system/ramblock.h"

/* Guest main RAM, which AgentENV stores outside the migration stream. */
bool agentenv_is_guest_ram(RAMBlock *block);

void agentenv_init(void);

#endif
