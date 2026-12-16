cmake_minimum_required(VERSION 3.24)
project(SentinelSocEnterprise VERSION 1.0.0 LANGUAGES CXX)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(CompilerHardening)
include(FindSentinelEcosystem)
include(CTest)

# Generate C++ Protobuf & gRPC sources for all 8 enterprise contracts
set(PROTO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/proto")
set(PROTO_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated_proto")
file(MAKE_DIRECTORY "${PROTO_GEN_DIR}")

set(PROTO_FILES
    common
    fleet
    intelligence
    model_ota
    telemetry
    automation
    forge_studio
    copilot_trism
)

set(GENERATED_PROTO_SRCS "")
set(GENERATED_PROTO_HDRS "")

foreach(pf IN LISTS PROTO_FILES)
    set(pfile "${PROTO_DIR}/${pf}.proto")
    set(pb_cc "${PROTO_GEN_DIR}/${pf}.pb.cc")
    set(pb_h  "${PROTO_GEN_DIR}/${pf}.pb.h")
    set(grpc_cc "${PROTO_GEN_DIR}/${pf}.grpc.pb.cc")
    set(grpc_h  "${PROTO_GEN_DIR}/${pf}.grpc.pb.h")

    add_custom_command(
        OUTPUT "${pb_cc}" "${pb_h}" "${grpc_cc}" "${grpc_h}"
        COMMAND ${PROTOC_BIN}
            --proto_path=${PROTO_DIR}
            --cpp_out=${PROTO_GEN_DIR}
            --grpc_out=${PROTO_GEN_DIR}
            --plugin=protoc-gen-grpc=${GRPC_CPP_PLUGIN}
            ${pfile}
        DEPENDS ${pfile}
        COMMENT "Compiling gRPC/Protobuf contract: ${pf}.proto"
    )
    list(APPEND GENERATED_PROTO_SRCS "${pb_cc}" "${grpc_cc}")
    list(APPEND GENERATED_PROTO_HDRS "${pb_h}" "${grpc_h}")
endforeach()

add_library(sentinel_soc_proto STATIC ${GENERATED_PROTO_SRCS} ${GENERATED_PROTO_HDRS})
target_include_directories(sentinel_soc_proto PUBLIC "${PROTO_GEN_DIR}")
target_link_libraries(sentinel_soc_proto PUBLIC ${SENTINEL_GRPC_TARGETS})
target_compile_features(sentinel_soc_proto PUBLIC cxx_std_20)

add_subdirectory(shared)
add_subdirectory(client)
add_subdirectory(manager)
add_subdirectory(ui/qt6_command_center)
add_subdirectory(tests)

include(PackagingDeb)
