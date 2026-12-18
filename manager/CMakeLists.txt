add_library(sentinel_manager_core STATIC
    src/fleet_pki_authority.cpp
    src/rbac_auth_service.cpp
    src/fleet_registry.cpp
    src/federated_mesh_controller.cpp
    src/killchain_correlator.cpp
    src/trism_copilot_service.cpp
    src/compliance_audit_engine.cpp
    src/pdf_dossier_generator.cpp
    src/canary_ota_controller.cpp
    src/manager_server.cpp
)

target_include_directories(sentinel_manager_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    /home/kami/net-guard/include
)

target_link_libraries(sentinel_manager_core PUBLIC
    sentinel_soc_common
    ${SENTINEL_LIB_NET_GUARD}
)

sentinel_apply_hardening(sentinel_manager_core)

add_executable(sentinel-managerd src/main.cpp)
target_link_libraries(sentinel-managerd PRIVATE sentinel_manager_core)
set_target_properties(sentinel-managerd PROPERTIES
    BUILD_RPATH "${CMAKE_BINARY_DIR}/guard_libs"
    INSTALL_RPATH "/opt/sentinel-soc/lib:/usr/local/lib"
)
sentinel_apply_hardening(sentinel-managerd)

add_executable(sentinel-manager-ctl cli/sentinel_manager_ctl.cpp)
target_link_libraries(sentinel-manager-ctl PRIVATE sentinel_manager_core)
set_target_properties(sentinel-manager-ctl PROPERTIES
    BUILD_RPATH "${CMAKE_BINARY_DIR}/guard_libs"
    INSTALL_RPATH "/opt/sentinel-soc/lib:/usr/local/lib"
)
sentinel_apply_hardening(sentinel-manager-ctl)