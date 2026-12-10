cmake_minimum_required(VERSION 3.22)
project(CertViewer VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set_property(GLOBAL PROPERTY USE_FOLDERS ON)

set(CERTVIEWER_GIT_VERSION_HEADER "${CMAKE_CURRENT_BINARY_DIR}/gitversion.h")
execute_process(
    COMMAND "${CMAKE_COMMAND}"
        "-DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
        "-DOUTPUT_FILE=${CERTVIEWER_GIT_VERSION_HEADER}"
        "-DVERSION=${PROJECT_VERSION}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/src/cmake/GenerateGitVersion.cmake"
)
add_custom_target(certviewer_git_version ALL
    COMMAND "${CMAKE_COMMAND}"
        "-DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
        "-DOUTPUT_FILE=${CERTVIEWER_GIT_VERSION_HEADER}"
        "-DVERSION=${PROJECT_VERSION}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/src/cmake/GenerateGitVersion.cmake"
    BYPRODUCTS "${CERTVIEWER_GIT_VERSION_HEADER}"
    VERBATIM
)

if(WIN32)
    enable_language(RC)
    set(CERTVIEWER_RC_VERSION "${PROJECT_VERSION_MAJOR},${PROJECT_VERSION_MINOR},${PROJECT_VERSION_PATCH},0")
    configure_file(src/certviewer.rc.in ${CMAKE_CURRENT_BINARY_DIR}/certviewer.rc @ONLY)
    set_source_files_properties(${CMAKE_CURRENT_BINARY_DIR}/certviewer.rc PROPERTIES
        OBJECT_DEPENDS "${CERTVIEWER_GIT_VERSION_HEADER}"
    )
    set(CERTVIEWER_RC_SOURCES ${CMAKE_CURRENT_BINARY_DIR}/certviewer.rc)
endif()

if(MSVC)
    add_compile_options("$<$<CONFIG:RelWithDebInfo>:/Zi>")
    add_compile_options("$<$<CONFIG:Release>:/Zi>")
    add_link_options(
        "$<$<CONFIG:Release>:/DEBUG>"
        "$<$<CONFIG:RelWithDebInfo>:/DEBUG>"
        "$<$<CONFIG:Release>:/OPT:REF>"
        "$<$<CONFIG:Release>:/OPT:ICF>"
    )
endif()

find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets)

# Use the sibling SDK checkout when present, otherwise fetch it.
set(SEER_SDK_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../Seer-sdk")
if(EXISTS "${SEER_SDK_DIR}/seer/viewerbase.h")
    set(SEER_SDK_INCLUDE "${SEER_SDK_DIR}")
else()
    include(FetchContent)
    FetchContent_Declare(SeerSdk
        GIT_REPOSITORY https://github.com/ccseer/Seer-sdk.git
        # Pin the reviewed SDK revision so a source revision cannot silently
        # build against different future headers.
        GIT_TAG        12f0c0d402ddbe18c3a8f126fee0ffe216152284
    )
    FetchContent_MakeAvailable(SeerSdk)
    set(SEER_SDK_INCLUDE "${seersdk_SOURCE_DIR}")
endif()

set(CERTVIEWER_SOURCES
    src/plugin.cpp
    src/plugin.h
    src/certviewer.cpp
    src/certviewer.h
    src/config.cpp
    src/config.h
    src/core/derwalk.cpp
    src/core/derwalk.h
    src/core/certmodel.cpp
    src/core/certmodel.h
    src/core/certinfo.cpp
    src/core/certinfo.h
    src/core/containerprobe.cpp
    src/core/containerprobe.h
    src/core/pemsplitter.cpp
    src/core/pemsplitter.h
    src/core/pfxloader.cpp
    src/core/pfxloader.h
    src/core/chainbuilder.cpp
    src/core/chainbuilder.h
    src/core/keymatcher.cpp
    src/core/keymatcher.h
    src/core/securebytes.h
    src/core/worker.cpp
    src/core/worker.h
    src/ui/metrics.h
    src/ui/chip.cpp
    src/ui/chip.h
    src/ui/flowlayout.cpp
    src/ui/flowlayout.h
    src/ui/summarycard.cpp
    src/ui/summarycard.h
    src/ui/certlist.cpp
    src/ui/certlist.h
    src/ui/certdetails.cpp
    src/ui/certdetails.h
    src/ui/passphrasebar.cpp
    src/ui/passphrasebar.h
    src/ui/emptystate.cpp
    src/ui/emptystate.h
    "${SEER_SDK_INCLUDE}/seer/viewerbase.h"
    ${CERTVIEWER_RC_SOURCES}
)

add_library(CertViewer MODULE ${CERTVIEWER_SOURCES})
add_dependencies(CertViewer certviewer_git_version)

target_include_directories(CertViewer PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${SEER_SDK_INCLUDE}"
    "${CMAKE_CURRENT_BINARY_DIR}"
)

target_link_libraries(CertViewer PRIVATE
    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    crypt32
    ncrypt
    normaliz
)

set_target_properties(CertViewer PROPERTIES
    OUTPUT_NAME "CertViewer"
    SUFFIX ".dll"
    PREFIX ""
)

option(BUILD_TESTS "Build tests" ON)
if(BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
