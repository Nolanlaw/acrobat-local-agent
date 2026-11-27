cmake_minimum_required(VERSION 3.25)
project(AcrobatAgentNative LANGUAGES C CXX)

if(NOT WIN32 OR NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "Build with 64-bit Windows MSVC and an x64 Acrobat DC SDK.")
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(ADOBE_PLUGIN_SUPPORT "" CACHE PATH "Licensed Acrobat SDK PluginSupport directory")
set(ADOBE_BROKER_SUPPORT "" CACHE PATH "Licensed Acrobat SDK PIBrokerSDK directory")
set(ADOBE_IPC_LIB "" CACHE FILEPATH "Optional prebuilt x64 Release ipc_lib.lib from the SDK")
set(ADOBE_IPC_PROJECT "" CACHE FILEPATH "Optional path to the SDK ipc_lib.vcxproj")
if(NOT IS_DIRECTORY "${ADOBE_PLUGIN_SUPPORT}/Headers")
    message(FATAL_ERROR "Set ADOBE_PLUGIN_SUPPORT to the licensed Acrobat DC SDK PluginSupport directory.")
endif()
if(NOT ADOBE_BROKER_SUPPORT)
    set(ADOBE_BROKER_SUPPORT "${ADOBE_PLUGIN_SUPPORT}/PIBrokerSDK")
endif()
set(headers "${ADOBE_PLUGIN_SUPPORT}/Headers")
set(pi_main "${headers}/API/PIMain.c")
set(sandbox "${ADOBE_BROKER_SUPPORT}/API/Public/sandboxpisdk")
set(sandbox_server "${sandbox}/server/SandboxPIServerMain.cpp")
set(sandbox_client_lib "${sandbox}/libs/release_x64/sandbox_pisdk_client.lib")
set(sandbox_server_lib "${sandbox}/libs/release_x64/sandbox_pisdk_server.lib")
set(ipc_source "${ADOBE_BROKER_SUPPORT}/simple-ipc-lib/src")
foreach(required IN ITEMS "${pi_main}" "${sandbox_server}" "${sandbox_client_lib}" "${sandbox_server_lib}")
    if(NOT EXISTS "${required}")
        message(FATAL_ERROR "SDK dependency absent: ${required}. Check the x64 Acrobat DC SDK and PIBrokerSDK layout.")
    endif()
endforeach()
file(GLOB_RECURSE sdk_headers LIST_DIRECTORIES FALSE "${headers}/*.h")
set(sdk_include_dirs "${headers}")
foreach(header_file IN LISTS sdk_headers)
    get_filename_component(header_dir "${header_file}" DIRECTORY)
    list(APPEND sdk_include_dirs "${header_dir}")
endforeach()
list(REMOVE_DUPLICATES sdk_include_dirs)

if(ADOBE_IPC_LIB)
    if(NOT EXISTS "${ADOBE_IPC_LIB}")
        message(FATAL_ERROR "ADOBE_IPC_LIB does not exist.")
    endif()
    set(ipc_library "${ADOBE_IPC_LIB}")
else()
    if(NOT ADOBE_IPC_PROJECT)
        file(GLOB_RECURSE ipc_projects "${ADOBE_BROKER_SUPPORT}/ipc_lib.vcxproj")
        list(LENGTH ipc_projects ipc_project_count)
        if(NOT ipc_project_count EQUAL 1)
            message(FATAL_ERROR "Set ADOBE_IPC_PROJECT to the SDK ipc_lib.vcxproj or supply ADOBE_IPC_LIB.")
        endif()
        list(GET ipc_projects 0 ADOBE_IPC_PROJECT)
    endif()
    if(NOT EXISTS "${ADOBE_IPC_PROJECT}" OR NOT CMAKE_VS_MSBUILD_COMMAND)
        message(FATAL_ERROR "Use a Visual Studio x64 generator with the SDK ipc_lib project or provide ADOBE_IPC_LIB.")
    endif()
    set(ipc_output "${CMAKE_CURRENT_BINARY_DIR}/sdk-ipc")
    set(ipc_library "${ipc_output}/ipc_lib.lib")
    add_custom_command(OUTPUT "${ipc_library}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${ipc_output}"
        COMMAND "${CMAKE_VS_MSBUILD_COMMAND}" "${ADOBE_IPC_PROJECT}" /nologo
                /p:Configuration=Release /p:Platform=x64 "/p:OutDir=${ipc_output}/"
                "/p:IntDir=${ipc_output}/obj/"
        DEPENDS "${ADOBE_IPC_PROJECT}"
        VERBATIM)
    add_custom_target(acrobat_sdk_ipc DEPENDS "${ipc_library}")
endif()

add_library(agent_pipe STATIC shared/PipeEndpoint.cpp)
target_include_directories(agent_pipe PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/shared")
target_link_libraries(agent_pipe PUBLIC advapi32)
target_compile_definitions(agent_pipe PUBLIC NOMINMAX WINVER=0x0A00 _WIN32_WINNT=0x0A00 UNICODE _UNICODE)

set(sandbox_includes
    "${ADOBE_BROKER_SUPPORT}/API/Include"
    "${ADOBE_BROKER_SUPPORT}/API/Public"
    "${sandbox}" "${sandbox}/client" "${sandbox}/server" "${ipc_source}")
set_source_files_properties("${pi_main}" PROPERTIES
    COMPILE_DEFINITIONS "PlugInMain=AcrobatSdkPlugInMain")
set_source_files_properties(plugin/AgentSandboxClient.cpp PROPERTIES
    COMPILE_OPTIONS "/Zc:wchar_t-")

add_library(AcrobatAgentBridge MODULE
    plugin/AcrobatAgentBridge.cpp plugin/AgentSandboxClient.cpp plugin/AcrobatAgentBridge.def "${pi_main}")
set_target_properties(AcrobatAgentBridge PROPERTIES PREFIX "" SUFFIX ".api")
target_include_directories(AcrobatAgentBridge PRIVATE ${sdk_include_dirs} ${sandbox_includes})
target_compile_definitions(AcrobatAgentBridge PRIVATE WIN_ENV=1 WIN_PLATFORM=1 ACROBAT_SANDBOX=1 ACRO_SDK_LEVEL=0x000A0000 _CRT_SECURE_NO_WARNINGS)
target_compile_options(AcrobatAgentBridge PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/permissive> /wd4819)
target_link_libraries(AcrobatAgentBridge PRIVATE agent_pipe "${sandbox_client_lib}" "${ipc_library}"
    shell32 ole32 user32 shlwapi)

add_executable(AcrobatAgentSandboxBroker WIN32 broker/AgentSandboxBroker.cpp "${sandbox_server}")
target_include_directories(AcrobatAgentSandboxBroker PRIVATE ${sdk_include_dirs} ${sandbox_includes})
target_compile_definitions(AcrobatAgentSandboxBroker PRIVATE WIN_ENV=1 WIN_PLATFORM=1 ACROBAT_SANDBOX=1 _CRT_SECURE_NO_WARNINGS)
target_compile_options(AcrobatAgentSandboxBroker PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/permissive>)
target_link_libraries(AcrobatAgentSandboxBroker PRIVATE agent_pipe "${sandbox_server_lib}" "${ipc_library}"
    user32 shlwapi)
if(TARGET acrobat_sdk_ipc)
    add_dependencies(AcrobatAgentBridge acrobat_sdk_ipc)
    add_dependencies(AcrobatAgentSandboxBroker acrobat_sdk_ipc)
endif()

# The install prefix is a packaging directory selected by the caller.
install(TARGETS AcrobatAgentBridge LIBRARY DESTINATION plug_ins)
install(TARGETS AcrobatAgentSandboxBroker RUNTIME DESTINATION plug_ins/pi_brokers)
