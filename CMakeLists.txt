cmake_minimum_required(VERSION 3.24)
if(CMAKE_GENERATOR_PLATFORM AND NOT CMAKE_GENERATOR_PLATFORM MATCHES "^[xX]64(,|$)")
  message(FATAL_ERROR "This package requires -A x64. Requested ${CMAKE_GENERATOR_PLATFORM}.")
endif()
file(STRINGS VERSION TAG_VERSION LIMIT_COUNT 1)
project(TeamsAlwaysGreen VERSION ${TAG_VERSION} LANGUAGES CXX RC)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS VERSION)

if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR
   NOT MSVC_CXX_ARCHITECTURE_ID STREQUAL "x64" OR
   (CMAKE_VS_PLATFORM_NAME AND NOT CMAKE_VS_PLATFORM_NAME STREQUAL "x64"))
  message(FATAL_ERROR "Use the x64 MSVC toolchain (-A x64). Detected ${MSVC_CXX_ARCHITECTURE_ID}.")
endif()
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# Use MSVC's size preset, including its default inlining policy.
string(REPLACE "/O2 /Ob2" "/O1" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:/W4;/permissive-;/utf-8;/EHsc>")
option(STRICT_BUILD "Treat MSVC warnings as errors" OFF)
if(STRICT_BUILD)
  add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:/WX>")
  add_link_options(/WX)
endif()
configure_file(native/app.rc.in app.rc @ONLY)

function(tray_target target)
  add_executable(${target} WIN32 native/main.cpp native/menu.cpp
    "${CMAKE_CURRENT_BINARY_DIR}/app.rc")
  # RC embeds the manifest so a comma in the checkout is never parsed as a
  # /MANIFESTINPUT option delimiter. Disable the linker's second manifest.
  target_link_options(${target} PRIVATE /MANIFEST:NO)
  target_include_directories(${target} PRIVATE native)
  target_compile_options(${target} PRIVATE "$<$<AND:$<CONFIG:Release>,$<COMPILE_LANGUAGE:CXX>>:/GL>")
  target_link_options(${target} PRIVATE "$<$<CONFIG:Release>:/LTCG;/OPT:REF;/OPT:ICF>")
  target_link_libraries(${target} PRIVATE shell32 user32 gdi32 advapi32 wtsapi32 d2d1 dwrite dwmapi)
endfunction()

tray_target(tag)
set_target_properties(tag PROPERTIES OUTPUT_NAME "Teams Always Green")
install(TARGETS tag RUNTIME DESTINATION .)
install(SCRIPT cmake/VerifyX64.cmake)
install(FILES LICENSE DESTINATION .)

option(BUILD_TESTING "Build isolated test targets" OFF)
if(BUILD_TESTING)
  enable_testing()
  tray_target(tag_probe)
  target_include_directories(tag_probe PRIVATE tests/native)
  target_compile_definitions(tag_probe PRIVATE TAG_TEST)
  add_executable(tag_tests tests/native/tests.cpp)
  add_executable(tag_smoke tests/native/smoke.cpp)
  target_include_directories(tag_smoke PRIVATE native)
  target_link_libraries(tag_smoke PRIVATE shell32 user32)
  target_link_libraries(tag_tests PRIVATE oleacc oleaut32 ole32 shell32)
  target_include_directories(tag_tests PRIVATE native)
  add_dependencies(tag_tests tag_probe)
  add_test(NAME unit COMMAND tag_tests --unit)
  add_test(NAME quiet_ui COMMAND "${CMAKE_COMMAND}" -P
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/native/QuietUI.cmake")
  add_test(NAME checkout_path COMMAND "${CMAKE_COMMAND}"
    "-DGENERATOR=${CMAKE_GENERATOR}" "-DPLATFORM=${CMAKE_GENERATOR_PLATFORM}"
    "-DCXX=${CMAKE_CXX_COMPILER}" "-DTOOLSET=${CMAKE_GENERATOR_TOOLSET}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/native/CheckoutPath.cmake")
  add_test(NAME architecture COMMAND "${CMAKE_COMMAND}" "-DEXECUTABLE=$<TARGET_FILE:tag>"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/VerifyX64.cmake")
  if(EXISTS "$ENV{SystemRoot}/SysWOW64/cmd.exe")
    add_test(NAME reject_x86 COMMAND "${CMAKE_COMMAND}" "-DEXECUTABLE=$ENV{SystemRoot}/SysWOW64/cmd.exe"
      -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/VerifyX64.cmake")
    set_tests_properties(reject_x86 PROPERTIES WILL_FAIL TRUE)
  endif()
  add_test(NAME desktop COMMAND tag_tests "$<TARGET_FILE:tag_probe>")
  set_tests_properties(desktop PROPERTIES TIMEOUT 45)
  add_test(NAME resources COMMAND tag_tests "$<TARGET_FILE:tag_probe>" --resources)
  set_tests_properties(desktop resources PROPERTIES LABELS interactive RUN_SERIAL TRUE)
  set_tests_properties(resources PROPERTIES TIMEOUT 60)
endif()

set(CPACK_GENERATOR ZIP)
set(CPACK_PACKAGE_CHECKSUM SHA256)
set(CPACK_PACKAGE_FILE_NAME "Teams-Always-Green-v${PROJECT_VERSION}-windows-x64")
set(CPACK_INCLUDE_TOPLEVEL_DIRECTORY OFF)
include(CPack)
