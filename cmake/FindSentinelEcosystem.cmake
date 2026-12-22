include(FindPackageHandleStandardArgs)
find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

find_package(OpenVINO REQUIRED PATHS
    /usr/lib/cmake/openvino2024.0.0
    /usr/lib/cmake
    /opt/intel/openvino/runtime/cmake
)

pkg_check_modules(YAML_CPP REQUIRED IMPORTED_TARGET yaml-cpp)
find_package(nlohmann_json QUIET)

find_program(PROTOC_BIN protoc REQUIRED)
find_program(GRPC_CPP_PLUGIN grpc_cpp_plugin REQUIRED)
pkg_check_modules(GRPC_PC QUIET IMPORTED_TARGET grpc++ protobuf)
if(GRPC_PC_FOUND)
    set(SENTINEL_GRPC_TARGETS PkgConfig::GRPC_PC)
else()
    find_package(Protobuf CONFIG REQUIRED)
    find_package(gRPC CONFIG REQUIRED)
    set(SENTINEL_GRPC_TARGETS gRPC::grpc++ protobuf::libprotobuf)
endif()

# System libraries (libbpf, libxdp, libxinfer, libblackbox) resolve strictly from system/local paths
foreach(sys_lib IN ITEMS bpf xdp xinfer blackbox)
    string(TOUPPER "${sys_lib}" LIB_UPPER)
    find_library(SENTINEL_LIB_${LIB_UPPER}
        NAMES ${sys_lib}
        HINTS /usr/lib/x86_64-linux-gnu /usr/local/lib
    )
    if(SENTINEL_LIB_${LIB_UPPER})
        message(STATUS "[SentinelEcosystem] Found system lib${sys_lib}: ${SENTINEL_LIB_${LIB_UPPER}}")
    endif()
endforeach()

# Isolate ONLY the 5 deterministic guard libraries into build/guard_libs/ so system OpenVINO/gRPC are never shadowed
set(SENTINEL_ISOLATED_GUARD_DIR "${CMAKE_BINARY_DIR}/guard_libs")
file(MAKE_DIRECTORY "${SENTINEL_ISOLATED_GUARD_DIR}")

foreach(guard_lib IN ITEMS ics_guard ccsds_guard net_guard motion_guard vision_guard)
    string(TOUPPER "${guard_lib}" LIB_UPPER)
    find_library(RAW_GUARD_${LIB_UPPER}
        NAMES ${guard_lib}
        HINTS /usr/local/lib /home/kami/sentinel-matrix/shared/lib
        NO_DEFAULT_PATH
    )
    if(NOT RAW_GUARD_${LIB_UPPER})
        find_library(RAW_GUARD_${LIB_UPPER} NAMES ${guard_lib})
    endif()
    if(RAW_GUARD_${LIB_UPPER})
        get_filename_component(_gname "${RAW_GUARD_${LIB_UPPER}}" NAME)
        set(_isolated_path "${SENTINEL_ISOLATED_GUARD_DIR}/${_gname}")
        file(CREATE_LINK "${RAW_GUARD_${LIB_UPPER}}" "${_isolated_path}" SYMBOLIC)
        set(SENTINEL_LIB_${LIB_UPPER} "${_isolated_path}")
        message(STATUS "[SentinelEcosystem] Isolated guard lib${guard_lib}: ${_isolated_path}")
    else()
        message(FATAL_ERROR "[SentinelEcosystem] Required guard library lib${guard_lib} not found")
    endif()
endforeach()

# Century Architecture SDK (100 Strategic Pillars + 15 Frontier Contracts)
find_package(SentinelCenturyPillars QUIET PATHS /usr/local/lib/cmake/SentinelCenturyPillars)
if(SentinelCenturyPillars_FOUND)
    set(SENTINEL_CENTURY_PILLARS_TARGET SentinelCenturyPillars::sentinel_century_pillars)
    message(STATUS "[SentinelEcosystem] Found SentinelCenturyPillars SDK (100 Pillars + 15 Frontier Contracts)")
else()
    set(SENTINEL_CENTURY_PILLARS_TARGET "")
    message(STATUS "[SentinelEcosystem] SentinelCenturyPillars SDK not found; continuing without Century headers")
endif()