#ifndef IOX_BPF_EXPERIMENTAL_H
#define IOX_BPF_EXPERIMENTAL_H

#include <bpf/bpf_core_read.h>

/*
 * Local wrappers for the modern BPF allocator / graph kfuncs.
 *
 * The project builds BPF programs with the kernel tools/lib include path, while
 * bpf_experimental.h lives under selftests.  Keep the tiny subset we need here
 * so policies can use graph data structures without depending on selftest
 * headers.  The kfunc prototypes themselves come from generated vmlinux.h.
 */
#define __contains(name, node) \
    __attribute__((btf_decl_tag("contains:" #name ":" #node)))

#define bpf_obj_new(type) \
    ((type *)bpf_obj_new_impl(bpf_core_type_id_local(type), NULL))
#define bpf_obj_drop(kptr) \
    bpf_obj_drop_impl(kptr, NULL)
#define bpf_refcount_acquire(kptr) \
    bpf_refcount_acquire_impl(kptr, NULL)

#define bpf_list_push_front(head, node) \
    bpf_list_push_front_impl(head, node, NULL, 0)
#define bpf_list_push_back(head, node) \
    bpf_list_push_back_impl(head, node, NULL, 0)

#define bpf_rbtree_add(root, node, less) \
    bpf_rbtree_add_impl(root, node, less, NULL, 0)

#endif
