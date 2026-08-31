/* msync(MS_SYNC) must not return before the pages it covers have been written
   out, and several threads must be able to be inside it at once.

   Each writeback is asynchronous, so the syscall hands every node scan a
   completion and sleeps until the last one reports back. A completion that is
   never applied, or applied to the wrong thread, leaves the caller asleep
   forever, which this test turns into a hang rather than a wrong answer. */

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

#include "../test_utils.h"

#define PAGESIZE        4096
#define THREADS         4
#define PAGES_PER_THREAD 8
#define ROUNDS          64
#define MAP_BYTES       (THREADS * PAGES_PER_THREAD * PAGESIZE)

static volatile unsigned char *map;

static void *sync_thread(void *arg)
{
    long id = (long)arg;
    volatile unsigned char *slice = map + id * PAGES_PER_THREAD * PAGESIZE;
    size_t len = PAGES_PER_THREAD * PAGESIZE;

    for (int round = 0; round < ROUNDS; round++) {
        for (int p = 0; p < PAGES_PER_THREAD; p++)
            slice[p * PAGESIZE] = round + id;
        test_assert(msync((void *)slice, len, MS_SYNC) == 0);
    }
    return NULL;
}

void test_msync_wait(int argc, char *argv[])
{
    pthread_t threads[THREADS];

    int fd = memfd_create("msync_wait", 0);
    test_assert(fd >= 0);
    test_assert(ftruncate(fd, MAP_BYTES) == 0);
    map = mmap(NULL, MAP_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    test_assert(map != MAP_FAILED);

    for (long i = 0; i < THREADS; i++)
        test_assert(pthread_create(&threads[i], NULL, sync_thread, (void *)i) == 0);
    for (int i = 0; i < THREADS; i++)
        test_assert(pthread_join(threads[i], NULL) == 0);

    test_assert(msync((void *)map, MAP_BYTES, MS_SYNC) == 0);
    test_assert(msync((void *)map, MAP_BYTES, MS_ASYNC) == 0);

    /* flag validation is unchanged by the wait */
    test_assert((msync((void *)map, MAP_BYTES, MS_SYNC | MS_ASYNC) == -1) && (errno == EINVAL));
    test_assert((msync((void *)map, MAP_BYTES, MS_INVALIDATE) == -1) && (errno == EBUSY));

    /* a hole in the range is still reported, and the mapped parts still sync */
    volatile unsigned char *hole = map + PAGES_PER_THREAD * PAGESIZE;
    test_assert(munmap((void *)hole, PAGESIZE) == 0);
    test_assert((msync((void *)map, MAP_BYTES, MS_SYNC) == -1) && (errno == ENOMEM));

    test_assert(munmap((void *)map, PAGES_PER_THREAD * PAGESIZE) == 0);
    test_assert(munmap((void *)(hole + PAGESIZE),
                       MAP_BYTES - PAGES_PER_THREAD * PAGESIZE - PAGESIZE) == 0);
    test_assert(close(fd) == 0);
}
