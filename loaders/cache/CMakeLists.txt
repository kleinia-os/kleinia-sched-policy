# cax_* cache eviction policies

set(CAX_COMMON_DIR "${CMAKE_CURRENT_SOURCE_DIR}/common")

set(CAX_POLICIES
	cax_fifo
	cax_mru
	cax_mglru
	cax_sampling
	cax_get_scan
	cax_s3fifo
	cax_lhd
)

set(CAX_OUT "${CMAKE_BINARY_DIR}/cache")
file(MAKE_DIRECTORY "${CAX_OUT}")

foreach(pol IN LISTS CAX_POLICIES)
	add_bpf_skeleton_executable(${pol}
		BPF "${pol}/${pol}.bpf.c"
		USER "${pol}/${pol}.c"
		INCLUDES
			"${CAX_COMMON_DIR}"
			"${CMAKE_CURRENT_SOURCE_DIR}/${pol}"
			"${CMAKE_SOURCE_DIR}/common"
		BPF_CFLAGS
			"-include" "${CAX_COMMON_DIR}/osx_cache_compat.h"
		OUTPUT_DIR "${CAX_OUT}"
	)
	target_compile_options(${pol} PRIVATE
		"SHELL:-include ${CAX_COMMON_DIR}/osx_cache_compat.h"
	)
	if(TARGET vmlinux_h)
		add_dependencies(${pol} vmlinux_h)
	endif()
endforeach()

add_custom_target(cax DEPENDS ${CAX_POLICIES})
