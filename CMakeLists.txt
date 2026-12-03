cmake_minimum_required(VERSION 3.16)
project(clcppa CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(OpenSSL 3.0 REQUIRED)

add_compile_options(-Wall -Wextra)

add_library(cppa src/cppa.cpp)
target_include_directories(cppa PUBLIC src)
target_link_libraries(cppa PUBLIC OpenSSL::Crypto)

add_executable(test_cppa tests/test_cppa.cpp)
target_link_libraries(test_cppa PRIVATE cppa)

add_executable(bench_cppa benchmarks/bench_cppa.cpp)
target_link_libraries(bench_cppa PRIVATE cppa)

enable_testing()
add_test(NAME test_cppa COMMAND test_cppa)
