#include <stdio.h>
#include <stdlib.h>

typedef struct Node {
    int val;
    struct Node *_Owned _Nullable next;
} Node;

static Node *_Owned _Nullable push_front(Node *_Owned _Nullable head, int val) {
    Node *_Owned _Nullable n = malloc(sizeof(Node));
    if (!n) {
        while (head) {
            Node *_Owned _Nullable nxt = _Take(head->next);
            free(head);
            head = _Take(nxt);
        }
        return NULL;
    }
    n->val = val;
    n->next = _Take(head);
    return _Take(n);
}

static int sum_list(const Node *_Nullable head) {
    int s = 0;
    const Node *_Nullable cur = head;
    while (cur) {
        s += cur->val;
        cur = cur->next;
    }
    return s;
}

static void free_list(Node *_Owned _Nullable head) {
    while (head) {
        Node *_Owned _Nullable nxt = _Take(head->next);
        free(head);
        head = _Take(nxt);
    }
}

int main(void) {
    Node *_Owned _Nullable head = NULL;
    for (int i = 1; i <= 10; i++) {
        Node *_Owned _Nullable nh = push_front(_Take(head), i * i);
        head = _Take(nh);
    }
    int s = sum_list(head);
    free_list(_Take(head));
    printf("%d\n", s);
    return s == 385 ? 0 : 1;
}
