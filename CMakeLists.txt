cmake_minimum_required(VERSION 3.20)
project(ArmoraAuthExample LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(ArmoraAuthExample
    ArmoraAuthExample/main.cpp
)

target_include_directories(ArmoraAuthExample PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if (WIN32)
    target_link_libraries(ArmoraAuthExample PRIVATE
        winhttp
        advapi32
        ole32
        bcrypt
    )
endif()
