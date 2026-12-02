add_executable(pm_test_cli test_cli.c)
target_link_libraries(pm_test_cli PRIVATE pm_cli pm_warnings)
add_test(NAME cli_and_text COMMAND pm_test_cli)

# Test-only prompt driver: never linked into the shipped CLI.
add_executable(pm_terminal_probe terminal_probe.c)
target_link_libraries(pm_terminal_probe PRIVATE pm_cli pm_warnings)

if(UNIX)
    find_package(Python3 3.8 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(NAME terminal_input
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/test_terminal.py"
                "$<TARGET_FILE:pm>" "$<TARGET_FILE:pm_terminal_probe>")
        set_tests_properties(terminal_input PROPERTIES TIMEOUT 90)
    else()
        message(WARNING "Python 3.8+ was not found: POSIX terminal integration tests are unavailable.")
    endif()
endif()
