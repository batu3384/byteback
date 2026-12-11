# Fails when a shell QML or JS file contains expert vocabulary. Matching is
# case-insensitive and whole-word; the list is the consumer-copy rule in the
# Phase 3A plan.
#
# Usage: cmake -DQML_DIR=<dir> -P check_plain_language.cmake

if(NOT DEFINED QML_DIR)
  message(FATAL_ERROR "QML_DIR is required")
endif()

set(forbidden "mft|sector|carve|carving|fvek|e01|nsrl|audit|hash|lba|checkpoint|hex|unallocated|fragment")
file(GLOB sources "${QML_DIR}/*.qml" "${QML_DIR}/*.js")
# Expert pages are the one place technical vocabulary is allowed.
list(FILTER sources EXCLUDE REGEX "/Expert[^/]*$")

set(violations "")
foreach(source IN LISTS sources)
  file(READ "${source}" content)
  string(TOLOWER "${content}" lowered)
  string(REGEX MATCHALL "(^|[^a-z0-9])(${forbidden})([^a-z0-9]|$)" hits "${lowered}")
  if(hits)
    get_filename_component(name "${source}" NAME)
    list(APPEND violations "${name}: ${hits}")
  endif()
endforeach()

if(violations)
  string(REPLACE ";" "\n  " report "${violations}")
  message(FATAL_ERROR "expert vocabulary in consumer copy:\n  ${report}")
endif()

list(LENGTH sources count)
message(STATUS "plain-language check passed (${count} files)")
