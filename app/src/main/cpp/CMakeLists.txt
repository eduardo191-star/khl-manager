# Builds the khleak root engine (rootd + su client + elevation chain)
# as an Android executable named libkhl.so.
#
# Why an executable and not a shared library: the app exec()s the binary
# directly (rootd needs its own process, watchdog pair and pty handling).
# Shared objects lack PT_INTERP and cannot be exec'd, so we build a PIE
# executable and name it lib*.so so AGP packages it into jniLibs and the
# installer extracts it to nativeLibraryDir (with useLegacyPackaging=true).

cmake_minimum_required(VERSION 3.22)
project(khl C)

set(KHL_SOURCES
    khleak/trace.c
    khleak/leak.c
    khleak/lagos_leak.c
    khleak/reclaim.c
    khleak/race.c
    khleak/plant.c
    khleak/rootd.c
    khleak/khlsu_policy.c
    khleak/khlsu_mount.c
    khleak/profile.c
    khleak/main.c
)

add_executable(khl ${KHL_SOURCES})

target_compile_options(khl PRIVATE
    -O2
    -Wall
    -fPIE
)

target_link_options(khl PRIVATE
    -pie
)

set_target_properties(khl PROPERTIES
    C_STANDARD 11
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/khlbin
)

# AGP only packages *.so files from the native output dir: copy the
# executable there under the libkhl.so name.
add_custom_command(TARGET khl POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy
        $<TARGET_FILE:khl>
        ${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/libkhl.so
)
