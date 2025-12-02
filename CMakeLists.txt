cmake_minimum_required(VERSION 3.10)

project(sniffer
    VERSION 1.0.0
    DESCRIPTION "A lightweight packet sniffer for macOS, designed for network analysis and debugging. Capture and inspect network traffic directly on your Mac."
    HOMEPAGE_URL "https://clement-antoine-xavier.github.io/sniffer/"
    LANGUAGES C
)

set(CMAKE_C_STANDARD 23)

set(SOURCES_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/sources")
set(HEADERS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/headers")

file(GLOB SOURCES "${SOURCES_DIRECTORY}/*.c")

add_executable(sniffer ${SOURCES})

target_include_directories(sniffer PRIVATE ${HEADERS_DIRECTORY})