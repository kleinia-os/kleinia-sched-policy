# Find libbpf headers and static library.
#
# Order:
#   1. -DLIBBPF_A= / -DLIBBPF_INCLUDE_DIR=
#   2. $KERNEL_SRC/tools/lib/bpf/{libbpf.a,.} and tools/include/uapi
#   3. pkg-config libbpf
#   4. system paths

set(_libbpf_hints)
if(KERNEL_SRC)
	list(APPEND _libbpf_hints
		"${KERNEL_SRC}/tools/lib/bpf"
		"${KERNEL_SRC}/tools/lib"
	)
endif()

if(LIBBPF_A)
	set(LibBpf_LIBRARY "${LIBBPF_A}")
else()
	find_library(LibBpf_LIBRARY
		NAMES libbpf.a bpf
		HINTS ${_libbpf_hints}
		PATH_SUFFIXES .
	)
endif()

if(LIBBPF_INCLUDE_DIR)
	set(LibBpf_INCLUDE_DIR "${LIBBPF_INCLUDE_DIR}")
else()
	find_path(LibBpf_INCLUDE_DIR
		NAMES bpf/libbpf.h
		HINTS ${_libbpf_hints}
			"${KERNEL_SRC}/tools/lib"
			/usr/include
	)
endif()

# UAPI headers (linux/bpf.h) often live under tools/include/uapi in kernel trees
if(KERNEL_SRC AND EXISTS "${KERNEL_SRC}/tools/include/uapi")
	set(LibBpf_UAPI_INCLUDE_DIR "${KERNEL_SRC}/tools/include/uapi")
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(LibBpf
	REQUIRED_VARS LibBpf_LIBRARY LibBpf_INCLUDE_DIR
)

if(LibBpf_FOUND)
	set(LIBBPF_LIBRARY "${LibBpf_LIBRARY}" CACHE FILEPATH "libbpf library")
	set(LIBBPF_INCLUDE_DIRS "${LibBpf_INCLUDE_DIR}" CACHE PATH "libbpf include")
	if(LibBpf_UAPI_INCLUDE_DIR)
		list(APPEND LIBBPF_INCLUDE_DIRS "${LibBpf_UAPI_INCLUDE_DIR}")
	endif()
	if(NOT TARGET LibBpf::LibBpf)
		add_library(LibBpf::LibBpf UNKNOWN IMPORTED)
		set_target_properties(LibBpf::LibBpf PROPERTIES
			IMPORTED_LOCATION "${LibBpf_LIBRARY}"
			INTERFACE_INCLUDE_DIRECTORIES "${LIBBPF_INCLUDE_DIRS}"
		)
	endif()
endif()
