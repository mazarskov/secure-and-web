add_executable(pm_test_cli test_cli.c)
target_link_libraries(pm_test_cli PRIVATE pm_cli pm_warnings)
add_test(NAME cli_and_text COMMAND pm_test_cli)

add_executable(pm_test_storage test_storage.c)
target_link_libraries(pm_test_storage PRIVATE pm_core pm_warnings)
add_test(NAME vault_storage COMMAND "${CMAKE_COMMAND}"
    "-DTEST_PROGRAM=$<TARGET_FILE:pm_test_storage>"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/run_vault_test.cmake")

add_executable(pm_test_encryption test_encryption.c)
target_link_libraries(pm_test_encryption PRIVATE pm_core pm_warnings)
add_test(NAME vault_encryption COMMAND "${CMAKE_COMMAND}"
    "-DTEST_PROGRAM=$<TARGET_FILE:pm_test_encryption>"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/run_vault_test.cmake")
add_executable(pm_test_vault_auth test_vault_auth.c)
target_link_libraries(pm_test_vault_auth PRIVATE pm_core pm_warnings Sodium::Sodium)
add_test(NAME vault_authentication COMMAND "${CMAKE_COMMAND}"
    "-DTEST_PROGRAM=$<TARGET_FILE:pm_test_vault_auth>"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/run_vault_test.cmake")
set_tests_properties(vault_storage vault_encryption vault_authentication PROPERTIES TIMEOUT 30)

if(UNIX)
    find_package(Python3 3.8 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_executable(pm_terminal_probe terminal_probe.c)
        target_link_libraries(pm_terminal_probe PRIVATE pm_cli pm_warnings)
        add_test(NAME terminal_input
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/test_terminal.py"
                "$<TARGET_FILE:pm>" "$<TARGET_FILE:pm_terminal_probe>")
        set_tests_properties(terminal_input PROPERTIES TIMEOUT 90)
    else()
        message(WARNING "Python 3.8+ was not found: POSIX terminal integration tests are unavailable.")
    endif()
endif()
