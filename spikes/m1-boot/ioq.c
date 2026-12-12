// SPDX-License-Identifier: GPL-3.0-or-later
#include "ioq.h"

#include <stdlib.h>

#define IOQ_MIN_CAP 16u

void ioq_init(ioq *q)
{
    q->p = NULL;
    q->cap = 0;
    q->head = 0;
    q->count = 0;
}

unsigned ioq_count(const ioq *q)
{
    return q->count;
}

// Double the buffer and copy the packets in logical order, so the head starts at index 0 again.
static int ioq_grow(ioq *q)
{
    unsigned ncap = q->cap ? q->cap * 2 : IOQ_MIN_CAP;
    ioq_packet *np = malloc((size_t)ncap * sizeof *np);
    unsigned i;

    if (!np) return -1;
    for (i = 0; i < q->count; i++) np[i] = q->p[(q->head + i) % q->cap];
    free(q->p);
    q->p = np;
    q->cap = ncap;
    q->head = 0;
    return 0;
}

int ioq_push(ioq *q, ioq_packet pk)
{
    if (q->count == q->cap && ioq_grow(q) != 0) return -1;
    q->p[(q->head + q->count) % q->cap] = pk;
    q->count++;
    return 0;
}

int ioq_pop(ioq *q, ioq_packet *out)
{
    if (q->count == 0) return -1;
    *out = q->p[q->head];
    q->head = (q->head + 1) % q->cap;
    q->count--;
    return 0;
}

void ioq_free(ioq *q)
{
    free(q->p);
    ioq_init(q);
}
