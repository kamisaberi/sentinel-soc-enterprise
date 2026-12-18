add_library(sentinel_soc_common STATIC
    src/crypto_mtls.cpp
    src/slab_envelope.cpp
    src/openvino_session.cpp
    src/criteria_ast.cpp
    src/mitre_catalog.cpp
    src/tpm_ima_attestation.cpp
)

target_include_directories(sentinel_soc_common PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(sentinel_soc_common PUBLIC
    sentinel_soc_proto
    openvino::runtime
    PkgConfig::YAML_CPP
    OpenSSL::Crypto
    OpenSSL::SSL
    Threads::Threads
)

sentinel_apply_hardening(sentinel_soc_common)
