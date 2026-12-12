# Fails when a shell QML or JS file (or consumer Turkish translation) contains
# expert vocabulary. Matching is case-insensitive and whole-word; the list is
# the consumer-copy rule in the Phase 3A plan.
#
# Usage: cmake -DQML_DIR=<dir> [-DTS_FILE=<ts>] -P check_plain_language.cmake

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

set(checked_ts 0)
if(DEFINED TS_FILE AND EXISTS "${TS_FILE}")
  set(checked_ts 1)
  set(forbidden_tr "${forbidden}|sektör|onaltılık|özet değeri")
  file(READ "${TS_FILE}" ts_content)
  # Split by <context> blocks and inspect consumer contexts only.
  string(ASCII 31 sep)
  string(REPLACE "<context>" "${sep}<context>" ts_marked "${ts_content}")
  string(REGEX MATCHALL "<context>[^${sep}]*" ts_contexts "${ts_marked}")
  foreach(ctx IN LISTS ts_contexts)
    if(ctx MATCHES "<name>([^<]+)</name>")
      set(ctx_name "${CMAKE_MATCH_1}")
      # Exempt Expert* pages and C++ controller contexts that carry expert messages.
      if(NOT ctx_name MATCHES "^Expert" AND NOT ctx_name STREQUAL "ScanController")
        string(REGEX MATCHALL "<translation[^>]*>([^<]+)</translation>" tr_tags "${ctx}")
        foreach(tag IN LISTS tr_tags)
          string(REGEX REPLACE "</?translation[^>]*>" "" tr_text "${tag}")
          string(TOLOWER "${tr_text}" tr_lower)
          string(REGEX MATCHALL "(^|[^a-z0-9çğıöşü])(${forbidden_tr})([^a-z0-9çğıöşü]|$)" tr_hits "${tr_lower}")
          if(tr_hits)
            list(APPEND violations "byteback_tr.ts [${ctx_name}]: ${tr_hits}")
          endif()
        endforeach()
      endif()
    endif()
  endforeach()
endif()

if(violations)
  string(REPLACE ";" "\n  " report "${violations}")
  message(FATAL_ERROR "expert vocabulary in consumer copy:\n  ${report}")
endif()

list(LENGTH sources count)
message(STATUS "plain-language check passed (${count} QML/JS files, ts=${checked_ts})")
