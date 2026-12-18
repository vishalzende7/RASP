cmake_minimum_required(VERSION 3.22.1)
project("core")
find_package(raspvault REQUIRED CONFIG)
add_library(
        ${CMAKE_PROJECT_NAME} SHARED
        core.cpp
)

target_link_libraries(core PRIVATE
        raspvault::raspvault
        log
)