add_executable(test_crypto_mtls unit/test_crypto_mtls.cpp)
target_link_libraries(test_crypto_mtls PRIVATE sentinel_soc_common)
add_test(NAME test_crypto_mtls COMMAND test_crypto_mtls)

add_executable(test_slab_vault_tamper unit/test_slab_vault_tamper.cpp)
target_link_libraries(test_slab_vault_tamper PRIVATE sentinel_soc_common)
add_test(NAME test_slab_vault_tamper COMMAND test_slab_vault_tamper)

add_executable(test_criteria_ast unit/test_criteria_ast.cpp)
target_link_libraries(test_criteria_ast PRIVATE sentinel_soc_common)
add_test(NAME test_criteria_ast COMMAND test_criteria_ast)

add_executable(test_openvino_session unit/test_openvino_session.cpp)
target_link_libraries(test_openvino_session PRIVATE sentinel_soc_common)
add_test(NAME test_openvino_session COMMAND test_openvino_session)

add_executable(test_agent_guards_pipeline unit/test_agent_guards_pipeline.cpp)
target_link_libraries(test_agent_guards_pipeline PRIVATE sentinel_agent_core)
set_target_properties(test_agent_guards_pipeline PROPERTIES
    BUILD_RPATH "${CMAKE_BINARY_DIR}/guard_libs"
)
add_test(NAME test_agent_guards_pipeline COMMAND test_agent_guards_pipeline)

add_executable(test_manager_soc_core unit/test_manager_soc_core.cpp)
target_link_libraries(test_manager_soc_core PRIVATE sentinel_manager_core)
set_target_properties(test_manager_soc_core PROPERTIES
    BUILD_RPATH "${CMAKE_BINARY_DIR}/guard_libs"
)
add_test(NAME test_manager_soc_core COMMAND test_manager_soc_core)

add_test(NAME test_qt6_studio_boot
    COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen
            $<TARGET_FILE:sentinel-studio-qt> --self-test
)

add_executable(test_pki_rbac_automation unit/test_pki_rbac_automation.cpp)
target_link_libraries(test_pki_rbac_automation PRIVATE sentinel_manager_core)
set_target_properties(test_pki_rbac_automation PROPERTIES
    BUILD_RPATH "${CMAKE_BINARY_DIR}/guard_libs"
)
add_test(NAME test_pki_rbac_automation COMMAND test_pki_rbac_automation)

if(SENTINEL_CENTURY_PILLARS_TARGET)
    add_executable(test_century_sdk_integration unit/test_century_sdk_integration.cpp)
    target_link_libraries(test_century_sdk_integration PRIVATE ${SENTINEL_CENTURY_PILLARS_TARGET})
    add_test(NAME test_century_sdk_integration COMMAND test_century_sdk_integration)
endif()