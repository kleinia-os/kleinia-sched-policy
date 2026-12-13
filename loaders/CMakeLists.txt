cmake_minimum_required(VERSION 3.16)
project(policies C)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

option(POLICIES_STATIC_LINK "Statically link libbpf/elf/z/zstd into loaders" ON)
option(IOX_DEBUG "Enable iox BPF/loader debug macros" OFF)
option(BUILD_IOX "Build iox_* IO policies" ON)
option(BUILD_CAX "Build cax_* cache policies" ON)

set(KERNEL_SRC "" CACHE PATH "Kernel source tree (libbpf / bpftool / vmlinux)")
set(LIBBPF_A "" CACHE FILEPATH "Path to libbpf.a")
set(LIBBPF_INCLUDE_DIR "" CACHE PATH "Directory containing bpf/libbpf.h")
set(BPFTOOL "" CACHE FILEPATH "Path to bpftool")
set(VMLINUX_BTF "" CACHE FILEPATH "vmlinux with BTF (for generating vmlinux.h)")
set(VMLINUX_H_INPUT "" CACHE FILEPATH "Pre-generated vmlinux.h (skip BTF dump)")

# --- tools ---
find_program(CLANG_EXECUTABLE NAMES clang clang-19 clang-18 clang-17 clang-16 REQUIRED)

if(NOT CMAKE_SYSTEM_PROCESSOR)
	set(CMAKE_SYSTEM_PROCESSOR "${CMAKE_HOST_SYSTEM_PROCESSOR}")
endif()
string(REPLACE "x86_64" "x86" BPF_ARCH "${CMAKE_SYSTEM_PROCESSOR}")
string(REPLACE "aarch64" "arm64" BPF_ARCH "${BPF_ARCH}")
string(REPLACE "ppc64le" "powerpc" BPF_ARCH "${BPF_ARCH}")
string(REPLACE "riscv64" "riscv" BPF_ARCH "${BPF_ARCH}")

find_package(Bpftool REQUIRED)
find_package(LibBpf REQUIRED)

if(POLICIES_STATIC_LINK)
	find_library(ELF_LIBRARY NAMES libelf.a elf REQUIRED PATH_SUFFIXES "" NO_DEFAULT_PATH
		PATHS /usr/lib /usr/lib/x86_64-linux-gnu /usr/local/lib)
	if(NOT ELF_LIBRARY)
		find_library(ELF_LIBRARY NAMES elf REQUIRED)
	endif()
	# Force .a for zlib/zstd when static linking
	find_library(ZLIB_LIBRARY_RELEASE NAMES libz.a z REQUIRED PATH_SUFFIXES ""
		PATHS /usr/lib /usr/lib/x86_64-linux-gnu /usr/local/lib)
	find_library(ZSTD_LIBRARY NAMES libzstd.a zstd REQUIRED PATH_SUFFIXES ""
		PATHS /usr/lib /usr/lib/x86_64-linux-gnu /usr/local/lib)
	set(ZLIB_LIBRARY "${ZLIB_LIBRARY_RELEASE}")
	add_library(ZLIB::ZLIB STATIC IMPORTED)
	set_target_properties(ZLIB::ZLIB PROPERTIES IMPORTED_LOCATION "${ZLIB_LIBRARY}")
else()
	find_package(ZLIB REQUIRED)
	find_library(ELF_LIBRARY NAMES elf REQUIRED)
	find_library(ZSTD_LIBRARY NAMES zstd)
endif()

message(STATUS "libelf: ${ELF_LIBRARY}")
message(STATUS "zlib: ${ZLIB_LIBRARY}")
message(STATUS "zstd: ${ZSTD_LIBRARY}")

include(BpfSkeleton)

set(POLICIES_COMMON_INCLUDES
	"${CMAKE_CURRENT_SOURCE_DIR}/common"
	${LIBBPF_INCLUDE_DIRS}
)

# --- vmlinux.h ---
set(VMLINUX_H_DIR "${CMAKE_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${VMLINUX_H_DIR}")
set(VMLINUX_H "${VMLINUX_H_DIR}/vmlinux.h")

if(VMLINUX_H_INPUT AND EXISTS "${VMLINUX_H_INPUT}")
	configure_file("${VMLINUX_H_INPUT}" "${VMLINUX_H}" COPYONLY)
	message(STATUS "Using pre-generated vmlinux.h: ${VMLINUX_H_INPUT}")
else()
	if(NOT VMLINUX_BTF)
		if(KERNEL_SRC)
			if(EXISTS "${KERNEL_SRC}/vmlinux")
				set(VMLINUX_BTF "${KERNEL_SRC}/vmlinux")
			elseif(EXISTS "${KERNEL_SRC}/vmlinux.unstripped")
				set(VMLINUX_BTF "${KERNEL_SRC}/vmlinux.unstripped")
			endif()
		endif()
		if(NOT VMLINUX_BTF AND EXISTS "/sys/kernel/btf/vmlinux")
			set(VMLINUX_BTF "/sys/kernel/btf/vmlinux")
		endif()
	endif()
	if(NOT VMLINUX_BTF OR NOT EXISTS "${VMLINUX_BTF}")
		message(FATAL_ERROR
			"Need vmlinux BTF or -DVMLINUX_H_INPUT=. "
			"Set -DKERNEL_SRC=, -DVMLINUX_BTF=, or -DVMLINUX_H_INPUT=")
	endif()
	add_custom_command(
		OUTPUT "${VMLINUX_H}"
		COMMAND ${BPFTOOL_EXECUTABLE} btf dump file "${VMLINUX_BTF}" format c > "${VMLINUX_H}"
		DEPENDS "${VMLINUX_BTF}"
		COMMENT "Generate vmlinux.h from ${VMLINUX_BTF}"
		VERBATIM
	)
	add_custom_target(vmlinux_h DEPENDS "${VMLINUX_H}")
	message(STATUS "vmlinux BTF: ${VMLINUX_BTF}")
endif()

# Ensure skeleton builds wait for vmlinux.h when generated
set(VMLINUX_H "${VMLINUX_H}" CACHE INTERNAL "")
set(VMLINUX_H_DIR "${VMLINUX_H_DIR}" CACHE INTERNAL "")
set(BPF_ARCH "${BPF_ARCH}" CACHE INTERNAL "")
set(CLANG_EXECUTABLE "${CLANG_EXECUTABLE}" CACHE INTERNAL "")
set(BPFTOOL_EXECUTABLE "${BPFTOOL_EXECUTABLE}" CACHE INTERNAL "")
set(POLICIES_STATIC_LINK "${POLICIES_STATIC_LINK}" CACHE INTERNAL "")
set(POLICIES_COMMON_INCLUDES "${POLICIES_COMMON_INCLUDES}" CACHE INTERNAL "")

if(BUILD_IOX)
	add_subdirectory(io)
endif()
if(BUILD_CAX)
	add_subdirectory(cache)
endif()

message(STATUS "Clang: ${CLANG_EXECUTABLE}")
message(STATUS "bpftool: ${BPFTOOL_EXECUTABLE}")
message(STATUS "libbpf: ${LIBBPF_LIBRARY}")
message(STATUS "Static link: ${POLICIES_STATIC_LINK}")
