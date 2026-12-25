# Include this snippet from windows/runner/CMakeLists.txt after add_executable(${BINARY_NAME} ...).
set(PVAULT_RUST_DLL "${CMAKE_CURRENT_SOURCE_DIR}/../../native/artifacts/windows/x64/vault_crypto_core.dll")
add_custom_command(TARGET ${BINARY_NAME} POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${PVAULT_RUST_DLL}"
    "$<TARGET_FILE_DIR:${BINARY_NAME}>/vault_crypto_core.dll"
  VERBATIM)
