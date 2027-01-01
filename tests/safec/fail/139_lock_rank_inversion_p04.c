/* EXPECT: [SC0181] */
/* Campaign 13 P0-4: acquiring a lower _Lock_rank while holding a higher _Lock_rank must fail [SC0181]. */
#include <safec.h>

struct _Capability("mutex") Mu { int dummy; };
extern void mu_lock(struct Mu *__single m) _Acquires_lock(m);
extern void mu_unlock(struct Mu *__single m) _Releases_lock(m);

typedef struct TwoLocks {
    struct Mu low _Lock_rank(10);
    struct Mu high _Lock_rank(20);
} TwoLocks;

void abba_deadlock(TwoLocks *__single t) {
    mu_lock(&t->high);
    mu_lock(&t->low); /* Rank 10 acquired while holding rank 20 -> [SC0181]! */
    mu_unlock(&t->low);
    mu_unlock(&t->high);
}
