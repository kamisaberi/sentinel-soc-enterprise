find_program(CLANG_BPF_BIN clang REQUIRED)

set(BPF_SRC "${CMAKE_CURRENT_SOURCE_DIR}/ebpf/sentinel_xdp_guard.bpf.c")
set(BPF_OBJ "${CMAKE_CURRENT_BINARY_DIR}/sentinel_xdp_guard.bpf.o")

add_custom_command(
    OUTPUT "${BPF_OBJ}"
    COMMAND ${CLANG_BPF_BIN} -g -O2 -target bpf -D__TARGET_ARCH_x86
            -I/usr/include -I/usr/include/x86_64-linux-gnu
            -c "${BPF_SRC}" -o "${BPF_OBJ}"
    DEPENDS "${BPF_SRC}"
    COMMENT "Compiling Ubuntu 26.04 Kernel 7.0 eBPF/XDP object: sentinel_xdp_guard.bpf.o"
)
add_custom_target(sentinel_xdp_bpf ALL DEPENDS "${BPF_OBJ}")

add_library(sentinel_agent_core STATIC
    src/ebpf_xdp_controller.cpp
    src/wx_edr_monitor.cpp
    src/cps_guard_hub.cpp
    src/openvino_ai_pipeline.cpp
    src/honeynet_decoy_mgr.cpp
    src/sync_soar_executor.cpp
    src/agent_daemon.cpp
)

target_include_directories(sentinel_agent_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    /home/kami/ics-guard/include
    /home/kami/ccsds-guard/include
    /home/kami/net-guard/include
    /home/kami/motion-guard/include
    /home/kami/vision-guard/include
)

target_link_libraries(sentinel_agent_core PUBLIC
    sentinel_soc_common
    ${SENTINEL_LIB_ICS_GUARD}
    ${SENTINEL_LIB_CCSDS_GUARD}
    ${SENTINEL_LIB_NET_GUARD}
    ${SENTINEL_LIB_MOTION_GUARD}
    ${SENTINEL_LIB_VISION_GUARD}
    ${SENTINEL_LIB_BPF}
)

sentinel_apply_hardening(sentinel_agent_core)

add_executable(sentinel-agentd src/main.cpp)
target_link_libraries(sentinel-agentd PRIVATE sentinel_agent_core)
add_dependencies(sentinel-agentd sentinel_xdp_bpf)
set_target_properties(sentinel-agentd PROPERTIES
    BUILD_RPATH "/usr/lib/x86_64-linux-gnu:/usr/local/lib:/home/kami/sentinel-matrix/shared/lib"
    INSTALL_RPATH "/opt/sentinel-soc/lib:/usr/local/lib"
)
sentinel_apply_hardening(sentinel-agentd)

add_executable(sentinel-agent-ctl cli/sentinel_agent_ctl.cpp)
target_link_libraries(sentinel-agent-ctl PRIVATE sentinel_agent_core)
set_target_properties(sentinel-agent-ctl PROPERTIES
    BUILD_RPATH "/usr/lib/x86_64-linux-gnu:/usr/local/lib:/home/kami/sentinel-matrix/shared/lib"
)
sentinel_apply_hardening(sentinel-agent-ctl)

add_executable(sentinel-vm2-it-target services_sim/vm2_it_target_service.cpp)
sentinel_apply_hardening(sentinel-vm2-it-target)

add_executable(sentinel-vm3-ot-plant services_sim/vm3_ot_cps_plant_service.cpp)
target_link_libraries(sentinel-vm3-ot-plant PRIVATE sentinel_agent_core)
set_target_properties(sentinel-vm3-ot-plant PROPERTIES
    BUILD_RPATH "/usr/lib/x86_64-linux-gnu:/usr/local/lib:/home/kami/sentinel-matrix/shared/lib"
)
sentinel_apply_hardening(sentinel-vm3-ot-plant)
