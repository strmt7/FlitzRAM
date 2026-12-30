#if defined(FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT)
#error Private mixed-workload variant must not be externally supplied.
#endif
#define FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT 1024
#include "real_mixed_sparse_workload_common_r0.hpp"
#undef FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT
