cmake_minimum_required(VERSION 3.14)
project(AES128)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Fetch GoogleTest
include(FetchContent)
FetchContent_Declare(
        googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG        v1.17.0
)
# For Windows: Prevent overriding the parent project's compiler/linker settings
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

# Tiny AES C
add_subdirectory(tiny-AES-c)

# User's AES Library
add_library(user_aes AES128.cpp AES128.h)
target_include_directories(user_aes PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

# Test Executable
enable_testing()

add_executable(validation_tests tests/validation_tests.cpp)
target_link_libraries(validation_tests
        PRIVATE
        user_aes
        tiny-aes
        GTest::gtest_main
)

include(GoogleTest)
gtest_discover_tests(validation_tests)
