/* Linux 7.0 page-flag compat for cache_ext policies (upstream targets 6.6). */
#ifndef OSX_CACHE_COMPAT_H
#define OSX_CACHE_COMPAT_H

/* vmlinux.h may not be parsed yet when forced via -include; use the 7.0 value. */
#ifndef PG_hugetlb
#define PG_hugetlb 244
#endif

#endif
