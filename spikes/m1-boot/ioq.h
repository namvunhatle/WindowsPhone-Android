// SPDX-License-Identifier: GPL-3.0-or-later
// FIFO of IO completion packets: a growable ring buffer, strictly first-in first-out.
#ifndef IOQ_H
#define IOQ_H

#include <stdint.h>

typedef struct { uint32_t key, apc, status, info; } ioq_packet;
typedef struct { ioq_packet *p; unsigned cap, head, count; } ioq;

void ioq_init(ioq *q);                    // empty queue, no allocation yet
int ioq_push(ioq *q, ioq_packet pk);      // append at the tail; 0 ok, -1 out of memory
int ioq_pop(ioq *q, ioq_packet *out);     // remove from the head; 0 ok, -1 when empty
unsigned ioq_count(const ioq *q);
void ioq_free(ioq *q);                    // release storage, leaves an empty queue

#endif
