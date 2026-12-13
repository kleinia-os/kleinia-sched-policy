# iox_* IO queueing policies

set(IOX_COMMON_DIR "${CMAKE_CURRENT_SOURCE_DIR}/common")

set(IOX_POLICIES
	iox_fifo
	iox_prio
	iox_none
	iox_mq_deadline
	iox_kyber
	iox_bfq
	iox_wedf
	iox_sp_edf
	iox_merge
)

set(iox_bpf_defs)
set(iox_user_defs)
if(IOX_DEBUG)
	list(APPEND iox_bpf_defs "IOX_DEBUG=1")
	list(APPEND iox_user_defs "IOX_DEBUG=1")
else()
	list(APPEND iox_bpf_defs "IOX_DEBUG=0")
	list(APPEND iox_user_defs "IOX_DEBUG=0")
endif()

set(IOX_OUT "${CMAKE_BINARY_DIR}/io")
file(MAKE_DIRECTORY "${IOX_OUT}")

foreach(pol IN LISTS IOX_POLICIES)
	add_bpf_skeleton_executable(${pol}
		BPF "${pol}/${pol}.bpf.c"
		USER "${pol}/${pol}.c"
		INCLUDES
			"${IOX_COMMON_DIR}"
			"${CMAKE_CURRENT_SOURCE_DIR}/${pol}"
		BPF_DEFINES ${iox_bpf_defs}
		USER_DEFINES ${iox_user_defs}
		OUTPUT_DIR "${IOX_OUT}"
	)
	if(TARGET vmlinux_h)
		add_dependencies(${pol} vmlinux_h)
	endif()
endforeach()

add_custom_target(iox DEPENDS ${IOX_POLICIES})
