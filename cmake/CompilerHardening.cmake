function(sentinel_apply_hardening target_name)
    target_compile_features(${target_name} PUBLIC cxx_std_20)
    target_compile_options(${target_name} PRIVATE
        -Wall -Wextra -Wpedantic
        -fstack-protector-strong
        -fno-omit-frame-pointer
        $<$<CONFIG:Release>:-O3 -D_FORTIFY_SOURCE=2>
    )
    if(UNIX AND NOT APPLE)
        target_link_options(${target_name} PRIVATE
            -Wl,-z,relro,-z,now
        )
    endif()
endfunction()
