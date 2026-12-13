# add_bpf_skeleton_executable(<name>
#   BPF <file.bpf.c>
#   USER <file.c>
#   [INCLUDES ...]
#   [BPF_DEFINES ...]
#   [USER_DEFINES ...]
#   [BPF_CFLAGS ...]      # extra clang flags for BPF (e.g. -include foo.h)
#   [OUTPUT_DIR <dir>]
# )
#
# Builds: .bpf.c -> .bpf.o -> .skel.h -> static executable <name>

function(add_bpf_skeleton_executable name)
	set(options)
	set(oneValueArgs BPF USER OUTPUT_DIR)
	set(multiValueArgs INCLUDES BPF_DEFINES USER_DEFINES BPF_CFLAGS)
	cmake_parse_arguments(ABS "${options}" "${oneValueArgs}" "${multiValueArgs}" ${ARGN})

	if(NOT ABS_BPF OR NOT ABS_USER)
		message(FATAL_ERROR "add_bpf_skeleton_executable(${name}): BPF and USER required")
	endif()

	if(NOT ABS_OUTPUT_DIR)
		set(ABS_OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}")
	endif()

	set(bpf_src "${ABS_BPF}")
	if(NOT IS_ABSOLUTE "${bpf_src}")
		set(bpf_src "${CMAKE_CURRENT_SOURCE_DIR}/${bpf_src}")
	endif()
	set(user_src "${ABS_USER}")
	if(NOT IS_ABSOLUTE "${user_src}")
		set(user_src "${CMAKE_CURRENT_SOURCE_DIR}/${user_src}")
	endif()

	set(gen_dir "${CMAKE_CURRENT_BINARY_DIR}/${name}.skel")
	file(MAKE_DIRECTORY "${gen_dir}")
	set(bpf_obj "${gen_dir}/${name}.bpf.o")
	set(skel_h "${gen_dir}/${name}.skel.h")

	set(bpf_inc_flags)
	foreach(inc IN LISTS ABS_INCLUDES POLICIES_COMMON_INCLUDES)
		list(APPEND bpf_inc_flags "-I${inc}")
	endforeach()
	list(APPEND bpf_inc_flags "-I${gen_dir}" "-I${VMLINUX_H_DIR}")

	set(bpf_def_flags)
	foreach(d IN LISTS ABS_BPF_DEFINES)
		list(APPEND bpf_def_flags "-D${d}")
	endforeach()

	# Clang system includes for BPF target
	execute_process(
		COMMAND ${CLANG_EXECUTABLE} -v -E -x c /dev/null
		ERROR_VARIABLE clang_v_err
		OUTPUT_QUIET
	)
	set(clang_sys_inc)
	string(REPLACE "\n" ";" clang_v_lines "${clang_v_err}")
	set(in_search FALSE)
	foreach(line IN LISTS clang_v_lines)
		if(line MATCHES "^#include <\\.\\.\\.> search starts here:")
			set(in_search TRUE)
			continue()
		endif()
		if(line MATCHES "^End of search list\\.")
			set(in_search FALSE)
			continue()
		endif()
		if(in_search)
			string(STRIP "${line}" incpath)
			if(IS_DIRECTORY "${incpath}")
				list(APPEND clang_sys_inc "-idirafter" "${incpath}")
			endif()
		endif()
	endforeach()

	add_custom_command(
		OUTPUT "${bpf_obj}"
		COMMAND ${CLANG_EXECUTABLE}
			-g -O2 -target bpf
			-D__TARGET_ARCH_${BPF_ARCH}
			${bpf_def_flags}
			${bpf_inc_flags}
			${clang_sys_inc}
			${ABS_BPF_CFLAGS}
			-Wno-missing-declarations
			-c "${bpf_src}" -o "${bpf_obj}"
		DEPENDS "${bpf_src}" "${VMLINUX_H}"
		COMMENT "BPF compile ${name}"
		VERBATIM
	)

	add_custom_command(
		OUTPUT "${skel_h}"
		COMMAND ${BPFTOOL_EXECUTABLE} gen skeleton "${bpf_obj}" > "${skel_h}"
		DEPENDS "${bpf_obj}"
		COMMENT "BPF skeleton ${name}"
		VERBATIM
	)

	add_executable(${name} "${user_src}" "${skel_h}")
	target_include_directories(${name} PRIVATE
		${gen_dir}
		${ABS_INCLUDES}
		${POLICIES_COMMON_INCLUDES}
		${VMLINUX_H_DIR}
	)
	foreach(d IN LISTS ABS_USER_DEFINES)
		target_compile_definitions(${name} PRIVATE ${d})
	endforeach()

	target_compile_options(${name} PRIVATE -g -O2)
	if(POLICIES_STATIC_LINK)
		target_link_options(${name} PRIVATE -static)
	endif()

	target_link_libraries(${name} PRIVATE LibBpf::LibBpf)
	if(ELF_LIBRARY)
		target_link_libraries(${name} PRIVATE ${ELF_LIBRARY})
	else()
		target_link_libraries(${name} PRIVATE elf)
	endif()
	target_link_libraries(${name} PRIVATE ZLIB::ZLIB)
	if(ZSTD_LIBRARY)
		target_link_libraries(${name} PRIVATE ${ZSTD_LIBRARY})
	endif()

	set_target_properties(${name} PROPERTIES
		RUNTIME_OUTPUT_DIRECTORY "${ABS_OUTPUT_DIR}"
	)
endfunction()
