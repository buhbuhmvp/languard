QT += core gui widgets
CONFIG += c++20 release
TARGET = languard-gui
TEMPLATE = app

INCLUDEPATH += src
SOURCES += src/core.cpp src/engine.cpp src/main_gui.cpp
HEADERS += src/languard.hpp

DEFINES += QT_NO_DEBUG_OUTPUT
LIBS += -lws2_32 -liphlpapi

# Keep the Qt runtime out of the repo; windeployqt copies what the exe needs at package time.
CONFIG -= console
