/* EXPECT: [SC0040] */
/* Campaign 16 M1: Soundness check — reading a payload union member when tag is a unit variant MUST still fail [SC0040]. */
#include <safec.h>

typedef enum ScTag {
    SCT_NONE = 0,
    SCT_INT  = 1
} ScTag;

typedef struct ScTagged {
    ScTag tag;
    union _Tagged_union(tag) {
        int i _When(SCT_INT);
    } u;
} ScTagged;

int bad(void) {
    ScTagged tv;
    tv.tag = SCT_NONE;
    return tv.u.i; /* Illegal read of SCT_INT member while tag == SCT_NONE! */
}
