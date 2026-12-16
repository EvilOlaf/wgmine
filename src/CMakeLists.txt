cmake_minimum_required(VERSION 3.7)
project(WireGuardKeyMine C)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

link_libraries(sodium m)

option(ENABLE_O64 "Enable fast search for 64bit systems" ON)

set(CMAKE_C_STANDARD 99)
set(SOURCE_FILES main.c)
set(CMAKE_C_FLAGS_RELEASE "-O3")

if(ENABLE_O64)
  add_definitions(-DO64)
endif()

add_executable(wgmine ${SOURCE_FILES})
