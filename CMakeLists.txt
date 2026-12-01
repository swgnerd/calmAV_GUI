cmake_minimum_required(VERSION 3.21)
project(FileInspector VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(MSVC)
    add_compile_options(/utf-8)
endif()

find_package(Qt6 6.5 REQUIRED COMPONENTS Core Gui Qml Quick QuickControls2)
qt_standard_project_setup(REQUIRES 6.5)

add_library(inspector_core STATIC
    src/scan/ScanController.cpp src/scan/ScanController.h
    src/updates/DatabaseManager.cpp src/updates/DatabaseManager.h
)
target_include_directories(inspector_core PUBLIC src src/scan src/updates)
target_link_libraries(inspector_core PUBLIC Qt6::Core PRIVATE Qt6::Gui)

qt_add_executable(inspect WIN32 src/main.cpp)
set(inspector_qml qml/Main.qml qml/ClamLogo.qml qml/ScanDetails.qml)
foreach(file IN LISTS inspector_qml)
    get_filename_component(name "${file}" NAME)
    set_source_files_properties("${file}" PROPERTIES QT_RESOURCE_ALIAS "${name}")
endforeach()
qt_add_qml_module(inspect
    URI FileInspector
    VERSION 1.0
    RESOURCE_PREFIX "/qt/qml"
    QML_FILES ${inspector_qml}
)
target_link_libraries(inspect PRIVATE inspector_core Qt6::Gui Qt6::Qml Qt6::Quick Qt6::QuickControls2)

include(GNUInstallDirs)
install(TARGETS inspect RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
qt_generate_deploy_qml_app_script(TARGET inspect OUTPUT_SCRIPT qt_deploy
    NO_TRANSLATIONS NO_UNSUPPORTED_PLATFORM_ERROR)
install(SCRIPT ${qt_deploy})

set(INSPECT_CLAMAV_RUNTIME "" CACHE PATH "Optional extracted Windows ClamAV distribution to bundle")
if(WIN32 AND INSPECT_CLAMAV_RUNTIME)
    set(engine_dest "${CMAKE_INSTALL_BINDIR}/clamav")
    install(FILES "${INSPECT_CLAMAV_RUNTIME}/clamscan.exe"
                  "${INSPECT_CLAMAV_RUNTIME}/freshclam.exe"
                  "${INSPECT_CLAMAV_RUNTIME}/COPYING.txt" DESTINATION "${engine_dest}")
    file(GLOB runtime_dlls CONFIGURE_DEPENDS "${INSPECT_CLAMAV_RUNTIME}/*.dll")
    install(FILES ${runtime_dlls} DESTINATION "${engine_dest}")
    install(DIRECTORY "${INSPECT_CLAMAV_RUNTIME}/certs" "${INSPECT_CLAMAV_RUNTIME}/COPYING"
        DESTINATION "${engine_dest}")
endif()

include(CTest)
if(BUILD_TESTING)
    find_package(Qt6 6.5 REQUIRED COMPONENTS Test)
    qt_add_executable(scan_smoke tests/ScanSmoke.cpp)
    set_target_properties(scan_smoke PROPERTIES WIN32_EXECUTABLE FALSE)
    qt_add_resources(scan_smoke test_ui
        PREFIX "/qt/qml/FileInspector" BASE qml FILES ${inspector_qml})
    target_link_libraries(scan_smoke PRIVATE inspector_core Qt6::Gui Qt6::Qml
        Qt6::Quick Qt6::QuickControls2 Qt6::Test)
    add_test(NAME scan_smoke COMMAND scan_smoke)
    set_tests_properties(scan_smoke PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software" TIMEOUT 150)
endif()
