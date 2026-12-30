cmake_minimum_required(VERSION 3.16)
set(SMARTDNS_VERSION "0.13.0")
string(REGEX MATCH "^([0-9]+[.][0-9]+[.][0-9]+)(-test[.][1-9][0-9]*)?$" valid_version "${SMARTDNS_VERSION}")
if(NOT valid_version)
    message(FATAL_ERROR "Invalid SmartDNS version: ${SMARTDNS_VERSION}")
endif()
project(smartdns_core VERSION ${CMAKE_MATCH_1} LANGUAGES C)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
add_compile_definitions(_POSIX_C_SOURCE=200809L)
add_compile_definitions(SMARTDNS_VERSION="${SMARTDNS_VERSION}")
add_compile_options(-Wall -Wextra -Wpedantic -Werror)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/builtin_hosts.c
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/embed-certs.py
            ${CMAKE_CURRENT_SOURCE_DIR}/../packaging/seed/russiafancy.hosts
            ${CMAKE_CURRENT_BINARY_DIR}/builtin_hosts.c smartdns_builtin_hosts
    DEPENDS ../packaging/seed/russiafancy.hosts ../scripts/embed-certs.py)
add_library(smartdns_wire src/wire.c src/hosts.c src/cache.c src/ai_runtime.c ${CMAKE_CURRENT_BINARY_DIR}/builtin_hosts.c)
target_include_directories(smartdns_wire PUBLIC include)
find_package(PkgConfig REQUIRED)
find_package(OpenSSL 3.5 REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/trust_bundle.c
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/embed-certs.py
            ${CMAKE_CURRENT_SOURCE_DIR}/certs/roots.pem ${CMAKE_CURRENT_BINARY_DIR}/trust_bundle.c
    DEPENDS certs/roots.pem ../scripts/embed-certs.py)
add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/update_key.c
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/embed-certs.py
            ${CMAKE_CURRENT_SOURCE_DIR}/../packaging/update-public.pem
            ${CMAKE_CURRENT_BINARY_DIR}/update_key.c smartdns_update_public_key
    DEPENDS ../packaging/update-public.pem ../scripts/embed-certs.py)
pkg_check_modules(QUIC REQUIRED IMPORTED_TARGET libngtcp2>=1.27.1 libngtcp2_crypto_ossl>=1.27.1)
pkg_check_modules(HTTP2 REQUIRED IMPORTED_TARGET libnghttp2>=1.72)
pkg_check_modules(HTTP3 REQUIRED IMPORTED_TARGET libnghttp3>=1.20)
pkg_check_modules(JSON REQUIRED IMPORTED_TARGET json-c>=0.19)
add_library(smartdns_telemetry src/telemetry.c)
target_link_libraries(smartdns_telemetry PUBLIC smartdns_wire PkgConfig::JSON)
add_library(smartdns_transport src/transport.c src/selection.c src/quic.c src/http2.c src/http3.c ${CMAKE_CURRENT_BINARY_DIR}/trust_bundle.c)
target_link_libraries(smartdns_transport PUBLIC smartdns_wire PkgConfig::QUIC PkgConfig::HTTP2 PkgConfig::HTTP3 OpenSSL::SSL OpenSSL::Crypto)
add_library(smartdns_puff STATIC ../third_party/puff/puff.c)
target_include_directories(smartdns_puff INTERFACE ../third_party/puff)
set(CMAKE_ASM_COMPILER "${CMAKE_C_COMPILER}")
enable_language(ASM)
execute_process(COMMAND ${CMAKE_C_COMPILER} -dumpmachine OUTPUT_VARIABLE cpu)
string(REGEX REPLACE "-.*" "" cpu "${cpu}")
if(cpu MATCHES "^mips")
    set(cpu mips)
elseif(cpu MATCHES "^arm")
    set(cpu arm)
endif()
set(uc ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/libucontext)
file(GLOB context_sources ${uc}/arch/${cpu}/*.S ${uc}/arch/${cpu}/*.c)
add_library(sdm_context STATIC ${context_sources})
target_include_directories(sdm_context SYSTEM PUBLIC ${uc}/include ${uc}/arch/${cpu}/include)
target_include_directories(sdm_context PRIVATE ${uc}/arch/common ${uc}/arch/${cpu})
set_target_properties(sdm_context PROPERTIES C_EXTENSIONS ON COMPILE_OPTIONS "-w")
add_executable(smartdns-core src/loop.c src/config.c
    src/routing.c
    src/health.c
    src/upstream.c
    src/dnssec.c
    src/recovery.c
    src/connections.c
    src/resolver.c
    src/control.c
    src/workers.c
    src/main.c src/validate.c)
target_link_libraries(smartdns-core PRIVATE sdm_context)
option(SDM_THIN_LTO "Use ThinLTO for the release executable" OFF)
if(SDM_THIN_LTO)
    target_compile_options(smartdns-core PRIVATE -flto=thin)
    target_link_options(smartdns-core PRIVATE -flto=thin)
endif()
find_library(SDM_VALIDATOR sdm_unbound REQUIRED)
target_link_libraries(smartdns-core PRIVATE ${SDM_VALIDATOR} OpenSSL::SSL OpenSSL::Crypto m)
target_link_libraries(smartdns-core PRIVATE smartdns_transport smartdns_telemetry)
find_package(Threads REQUIRED)
file(GLOB MANAGER_ASSET_INPUTS CONFIGURE_DEPENDS ../manager/web/*)
add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/dns_ai_catalog.c
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/embed-certs.py
            ${CMAKE_CURRENT_SOURCE_DIR}/../manager/dns-ai/seed.json
            ${CMAKE_CURRENT_BINARY_DIR}/dns_ai_catalog.c smartdns_ai_catalog
    DEPENDS ../manager/dns-ai/seed.json ../scripts/embed-certs.py)
add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/panel_assets.c
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/embed-assets.py
            ${CMAKE_CURRENT_BINARY_DIR}/panel_assets.c ${SMARTDNS_VERSION}
    DEPENDS ${MANAGER_ASSET_INPUTS} ../manager/default.json ../scripts/embed-assets.py)
add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/luci_view.c
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/embed-certs.py
            ${CMAKE_CURRENT_SOURCE_DIR}/../manager/luci/smartdns-manager.js
            ${CMAKE_CURRENT_BINARY_DIR}/luci_view.c sdm_luci
    DEPENDS ../manager/luci/smartdns-manager.js ../scripts/embed-certs.py)
add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/luci_proxy.c
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/embed-certs.py
            ${CMAKE_CURRENT_SOURCE_DIR}/../manager/luci/sdm.uc
            ${CMAKE_CURRENT_BINARY_DIR}/luci_proxy.c sdm_proxy
    DEPENDS ../manager/luci/sdm.uc ../scripts/embed-certs.py)
add_library(luci_view OBJECT ${CMAKE_CURRENT_BINARY_DIR}/luci_view.c ${CMAKE_CURRENT_BINARY_DIR}/luci_proxy.c)
target_sources(smartdns-core PRIVATE $<TARGET_OBJECTS:luci_view> ../manager/src/util.c ../manager/src/rules.c
    ../manager/src/net.c ../manager/src/operations.c ../manager/src/api.c
    ../manager/src/routes.c ../manager/src/server.c ../manager/src/priority.c ../manager/src/install_keenetic.c
    ../manager/src/install_openwrt.c
    ../manager/src/install_priority.c
    ../manager/src/install_upgrade.c
    ../manager/src/install_recovery.c
    ../manager/src/install.c ../manager/src/tasks.c ../manager/src/dns_restore.c
    ../manager/src/update.c ../manager/src/ai_catalog.c
    ../manager/src/ai_probe.c
    ../manager/src/ai_history.c
    ../manager/src/ai_dns.c ${CMAKE_CURRENT_BINARY_DIR}/panel_assets.c
    ${CMAKE_CURRENT_BINARY_DIR}/update_key.c ${CMAKE_CURRENT_BINARY_DIR}/dns_ai_catalog.c)
target_include_directories(smartdns-core PRIVATE ../manager/include)
target_link_libraries(smartdns-core PRIVATE smartdns_puff)
target_link_libraries(smartdns-core PRIVATE Threads::Threads)
enable_testing()
add_executable(test_core tests/test_core.c)
target_compile_options(test_core PRIVATE -UNDEBUG)
target_link_libraries(test_core PRIVATE smartdns_wire)
add_test(NAME wire_hosts COMMAND test_core)
add_executable(test_telemetry_memory tests/test_telemetry_memory.c)
target_link_libraries(test_telemetry_memory PRIVATE smartdns_telemetry)
add_test(NAME telemetry_memory COMMAND test_telemetry_memory)
set_tests_properties(telemetry_memory PROPERTIES ENVIRONMENT "ASAN_OPTIONS=quarantine_size_mb=0:thread_local_quarantine_size_kb=0")
add_executable(test_dns_restore tests/test_dns_restore.c ../manager/src/dns_restore.c)
target_include_directories(test_dns_restore PRIVATE ../manager/include)
target_compile_options(test_dns_restore PRIVATE -UNDEBUG)
target_link_libraries(test_dns_restore PRIVATE smartdns_transport smartdns_telemetry)
add_test(NAME dns_restore COMMAND test_dns_restore)
add_executable(test_install_flow $<TARGET_OBJECTS:luci_view> tests/test_install_flow.c tests/install_io.c ../manager/src/dns_restore.c)
target_include_directories(test_install_flow PRIVATE ../manager/include)
target_compile_options(test_install_flow PRIVATE -UNDEBUG -ffunction-sections -fdata-sections)
target_link_options(test_install_flow PRIVATE -Wl,--gc-sections)
target_link_libraries(test_install_flow PRIVATE smartdns_transport smartdns_telemetry Threads::Threads)
add_test(NAME install_flow COMMAND test_install_flow)
add_executable(test_ai_dns tests/test_ai_dns.c ../manager/src/util.c ../manager/src/net.c
    ${CMAKE_CURRENT_BINARY_DIR}/dns_ai_catalog.c)
target_include_directories(test_ai_dns PRIVATE ../manager/include)
target_compile_options(test_ai_dns PRIVATE -UNDEBUG -ffunction-sections -fdata-sections)
target_link_options(test_ai_dns PRIVATE -Wl,--gc-sections)
target_link_libraries(test_ai_dns PRIVATE smartdns_transport smartdns_telemetry Threads::Threads)
add_test(NAME ai_dns COMMAND test_ai_dns)
foreach(test IN ITEMS manager_http source_cache hosts_selection dot_relay update_version)
    add_executable(test_${test} tests/test_${test}.c ../manager/src/util.c)
    target_include_directories(test_${test} PRIVATE ../manager/include)
    target_compile_options(test_${test} PRIVATE -UNDEBUG -ffunction-sections -fdata-sections)
    target_link_options(test_${test} PRIVATE -Wl,--gc-sections)
    target_link_libraries(test_${test} PRIVATE smartdns_transport smartdns_telemetry Threads::Threads)
    add_test(NAME ${test} COMMAND test_${test})
endforeach()
target_sources(test_source_cache PRIVATE ../manager/src/rules.c)
target_sources(test_hosts_selection PRIVATE ../manager/src/rules.c ../manager/src/net.c
    ../manager/src/ai_dns.c ../manager/src/ai_catalog.c)
add_executable(test_dns_wait tests/test_dns_wait.c)
target_compile_options(test_dns_wait PRIVATE -UNDEBUG)
target_link_libraries(test_dns_wait PRIVATE smartdns_transport Threads::Threads)
add_test(NAME dns_wait COMMAND test_dns_wait)
add_executable(test_context_layout tests/test_context_layout.c)
target_compile_options(test_context_layout PRIVATE -UNDEBUG)
target_link_libraries(test_context_layout PRIVATE sdm_context Threads::Threads)
add_test(NAME context_layout COMMAND test_context_layout)
add_executable(test_selection tests/test_selection.c src/health.c)
target_include_directories(test_selection PRIVATE ../manager/include)
target_compile_options(test_selection PRIVATE -ffunction-sections -fdata-sections)
target_link_options(test_selection PRIVATE -Wl,--gc-sections)
target_compile_options(test_selection PRIVATE -UNDEBUG)
target_link_libraries(test_selection PRIVATE smartdns_transport smartdns_telemetry Threads::Threads)
add_test(NAME selection COMMAND test_selection)


add_library(quic_random_fixture OBJECT src/quic.c src/http3.c)
target_compile_definitions(quic_random_fixture PRIVATE SDM_QUIC_FIXTURE RAND_bytes=fixture_rand_bytes)
target_link_libraries(quic_random_fixture PRIVATE smartdns_transport)
add_executable(test_quic_random tests/test_quic_random.c $<TARGET_OBJECTS:quic_random_fixture>)
target_compile_options(test_quic_random PRIVATE -UNDEBUG)
target_link_libraries(test_quic_random PRIVATE smartdns_transport Threads::Threads)
add_test(NAME quic_random COMMAND test_quic_random)
