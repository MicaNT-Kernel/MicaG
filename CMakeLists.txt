cmake_minimum_required(VERSION 3.25)
project(MicaG VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Enforce clean warnings & optimizations
if (MSVC)
    add_compile_options(/W4 /permissive- /utf-8 /EHsc /O2)
else()
    add_compile_options(-Wall -Wextra -pedantic -O3)
endif()

# Output directories
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

# Include directories
include_directories(include)

# 1. Core MicaG Static Library
set(MICAG_SOURCES
    src/ipc.cpp
    src/integrity.cpp
    src/location.cpp
    src/biometrics.cpp
    src/notifications.cpp
    src/transport.cpp
    src/aidl.cpp
)

add_library(micag STATIC ${MICAG_SOURCES})
target_include_directories(micag PUBLIC include)

if (WIN32)
    target_link_libraries(micag PUBLIC ws2_32)
endif()

# 2. MicaG Host Daemon Executable
add_executable(micag_daemon src/daemon.cpp)
target_link_libraries(micag_daemon PRIVATE micag)

# 3. MicaG In-Guest Android Subsystem Client Agent
add_executable(micag_guest_agent src/guest_agent.cpp)
target_link_libraries(micag_guest_agent PRIVATE micag)

# 4. Verification Test Suite Executable
add_executable(micag_tests tests/test_main.cpp)
target_link_libraries(micag_tests PRIVATE micag)

# Enable CTest
enable_testing()
add_test(NAME MicaGVerification COMMAND micag_tests)
