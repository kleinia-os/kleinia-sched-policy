# Find bpftool executable.
#
# Prefers: -DBPFTOOL=... , $KERNEL_SRC/tools/bpf/bpftool/bpftool, then PATH.

find_program(Bpftool_EXECUTABLE
	NAMES bpftool
	HINTS
		"${BPFTOOL}"
		"${KERNEL_SRC}/tools/bpf/bpftool"
		/usr/local/sbin
		/usr/sbin
)

if(NOT Bpftool_EXECUTABLE AND BPFTOOL)
	set(Bpftool_EXECUTABLE "${BPFTOOL}")
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Bpftool
	REQUIRED_VARS Bpftool_EXECUTABLE
)

if(Bpftool_EXECUTABLE)
	set(BPFTOOL_EXECUTABLE "${Bpftool_EXECUTABLE}" CACHE FILEPATH "bpftool path")
endif()
