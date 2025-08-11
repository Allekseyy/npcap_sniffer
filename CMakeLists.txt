cmake_minimum_required(VERSION 3.16)

project(npcap_test LANGUAGES CXX)

set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(NPCAP_SDK_PATH "C:/Npcap-SDK")

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Core)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Core)

add_executable(npcap_test
  main.cpp
)

target_include_directories(npcap_test PRIVATE "C:/Npcap-SDK/Include")

if(WIN32)
    target_include_directories(npcap_test PRIVATE
        "C:/Program Files (x86)/Windows Kits/10/Include/10.0.22621.0/ucrt"
        "C:/Program Files (x86)/Windows Kits/10/Include/10.0.22621.0/um"
        "C:/Program Files (x86)/Windows Kits/10/Include/10.0.22621.0/shared"
        "C:/Program Files/Microsoft Visual Studio/2022/Community/VC/Tools/MSVC/14.38.33130/include"
    )
    target_link_directories(npcap_test PRIVATE
        "C:/Program Files (x86)/Windows Kits/10/Lib/10.0.22621.0/ucrt/x64"
        "C:/Program Files (x86)/Windows Kits/10/Lib/10.0.22621.0/um/x64"
        "C:/Program Files/Microsoft Visual Studio/2022/Community/VC/Tools/MSVC/14.38.33130/lib/x64"
    )
endif()

target_compile_definitions(npcap_test PUBLIC WPCAP HAVE_REMOTE)

target_link_libraries(npcap_test Qt${QT_VERSION_MAJOR}::Core
    "${NPCAP_SDK_PATH}/Lib/x64/wpcap.lib"
    "${NPCAP_SDK_PATH}/Lib/x64/Packet.lib"
    Iphlpapi
    ws2_32
)

include_directories("C:/Npcap-SDK/Include")

# Add Windows SDK include directories
if(WIN32)
    # This is a common path for the Windows SDK. If your SDK is installed elsewhere, you may need to adjust this.
    include_directories("C:/Program Files (x86)/Windows Kits/10/Include/10.0.22621.0/ucrt")
    include_directories("C:/Program Files (x86)/Windows Kits/10/Include/10.0.22621.0/um")
    include_directories("C:/Program Files (x86)/Windows Kits/10/Include/10.0.22621.0/shared")
    include_directories("C:/Program Files/Microsoft Visual Studio/2022/Community/VC/Tools/MSVC/14.38.33130/include")
    link_directories("C:/Program Files (x86)/Windows Kits/10/Lib/10.0.22621.0/um/x64")
    link_directories("C:/Program Files/Microsoft Visual Studio/2022/Community/VC/Tools/MSVC/14.38.33130/lib/x64")
endif()

target_compile_definitions(npcap_test PUBLIC WPCAP HAVE_REMOTE)

target_link_libraries(npcap_test Qt${QT_VERSION_MAJOR}::Core
    "${NPCAP_SDK_PATH}/Lib/x64/wpcap.lib"
    "${NPCAP_SDK_PATH}/Lib/x64/Packet.lib"
    Iphlpapi
    ws2_32
)

include(GNUInstallDirs)

install(TARGETS npcap_test
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
