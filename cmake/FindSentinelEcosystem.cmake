include(FindPackageHandleStandardArgs)
find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

# OpenVINO C++ Runtime (Ubuntu 26.04 system SDK)
find_package(OpenVINO REQUIRED PATHS
    /usr/lib/cmake/openvino2024.0.0
    /usr/lib/cmake
    /opt/intel/openvino/runtime/cmake
)

# yaml-cpp & nlohmann_json
pkg_check_modules(YAML_CPP REQUIRED IMPORTED_TARGET yaml-cpp)
find_package(nlohmann_json QUIET)

# Protobuf + gRPC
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

# Discover installed read-only baseline ecosystem libraries for Milestones 2-4
set(SENTINEL_ECOSYSTEM_LIB_HINTS
    /home/kami/sentinel-matrix/shared/lib
    /usr/local/lib
    /usr/lib/x86_64-linux-gnu
)

foreach(lib_name IN ITEMS xinfer blackbox ics_guard ccsds_guard net_guard motion_guard vision_guard bpf xdp)
    string(TOUPPER "${lib_name}" LIB_UPPER)
    find_library(SENTINEL_LIB_${LIB_UPPER}
        NAMES ${lib_name}
        HINTS ${SENTINEL_ECOSYSTEM_LIB_HINTS}
    )
    if(SENTINEL_LIB_${LIB_UPPER})
        message(STATUS "[SentinelEcosystem] Found lib${lib_name}: ${SENTINEL_LIB_${LIB_UPPER}}")
    else()
        message(STATUS "[SentinelEcosystem] Optional lib${lib_name} not found yet (checked at linking tier)")
    endif()
endforeach()
