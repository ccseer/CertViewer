cmake_minimum_required(VERSION 3.22)

find_package(Qt6 REQUIRED COMPONENTS Test)

set(CERT_CORE_SOURCES
    ../src/core/derwalk.cpp
    ../src/core/certmodel.cpp
    ../src/core/certinfo.cpp
    ../src/core/containerprobe.cpp
    ../src/core/pemsplitter.cpp
    ../src/core/pfxloader.cpp
    ../src/core/chainbuilder.cpp
    ../src/core/keymatcher.cpp
    ../src/core/securebytes.h
)

add_executable(cert_viewer_tests
    viewer_tests.cpp
    ${CERT_CORE_SOURCES}
)

target_include_directories(cert_viewer_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../src
    ${SEER_SDK_INCLUDE}
)

target_link_libraries(cert_viewer_tests PRIVATE
    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    Qt6::Test
    crypt32
    ncrypt
    normaliz
)

add_test(NAME CertViewerTests COMMAND cert_viewer_tests)
set_tests_properties(CertViewerTests PROPERTIES
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)
