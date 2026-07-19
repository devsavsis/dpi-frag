cmake_minimum_required(VERSION 3.16)
project(dpifrag CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(dpifrag src/main.cpp src/sni_split.cpp)

if(WIN32)
    target_link_libraries(dpifrag ws2_32)
endif()
