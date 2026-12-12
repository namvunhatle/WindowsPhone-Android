// SPDX-License-Identifier: GPL-3.0-or-later
// FIFO completion queue: empty pop, strict order, growth while the head is not at index 0, count, free and reuse.
#include <stdio.h>

#include "../ioq.h"

static int failures;

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "ioq_test: FAILED %s (line %d)\n", #c, __LINE__); failures++; } } while (0)

static ioq_packet make(uint32_t key)
{
    ioq_packet pk = { key, key + 1, key + 2, key + 3 };
    return pk;
}

int main(void)
{
    ioq q;
    ioq_packet pk;
    unsigned i;

    ioq_init(&q);
    CHECK(ioq_count(&q) == 0);
    CHECK(ioq_pop(&q, &pk) == -1);

    // Single push and pop, all four fields intact.
    CHECK(ioq_push(&q, make(10)) == 0);
    CHECK(ioq_count(&q) == 1);
    CHECK(ioq_pop(&q, &pk) == 0 && pk.key == 10 && pk.apc == 11 && pk.status == 12 && pk.info == 13);
    CHECK(ioq_count(&q) == 0);

    // Strict FIFO, also when the buffer grew while the head was not at index 0:
    // push 5, pop 3, push 20, then pop all and expect the original order.
    for (i = 0; i < 5; i++) CHECK(ioq_push(&q, make(i)) == 0);
    for (i = 0; i < 3; i++) CHECK(ioq_pop(&q, &pk) == 0 && pk.key == i);
    CHECK(ioq_count(&q) == 2);
    for (i = 5; i < 25; i++) CHECK(ioq_push(&q, make(i)) == 0);
    CHECK(ioq_count(&q) == 22);
    for (i = 3; i < 25; i++) CHECK(ioq_pop(&q, &pk) == 0 && pk.key == i);
    CHECK(ioq_count(&q) == 0);
    CHECK(ioq_pop(&q, &pk) == -1);

    // Free leaves an empty queue that can be used again.
    ioq_free(&q);
    CHECK(ioq_count(&q) == 0);
    CHECK(ioq_pop(&q, &pk) == -1);
    CHECK(ioq_push(&q, make(99)) == 0);
    CHECK(ioq_pop(&q, &pk) == 0 && pk.key == 99);
    ioq_free(&q);

    if (failures) return 1;
    puts("ok: ioq is a strict FIFO of IO completion packets");
    return 0;
}
