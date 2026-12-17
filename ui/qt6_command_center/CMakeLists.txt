find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets Quick QuickControls2 WebEngineQuick WebChannel Svg Network)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

add_executable(sentinel-studio-qt
    include/studio/studio_backend.hpp
    src/studio_backend.cpp
    src/main.cpp
    resources.qrc
)

target_include_directories(sentinel-studio-qt PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(sentinel-studio-qt PRIVATE
    sentinel_soc_common
    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    Qt6::Quick
    Qt6::QuickControls2
    Qt6::WebEngineQuick
    Qt6::WebChannel
    Qt6::Svg
    Qt6::Network
)

sentinel_apply_hardening(sentinel-studio-qt)
