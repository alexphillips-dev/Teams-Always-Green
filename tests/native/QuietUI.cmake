# Guard against reintroducing explicit Windows alerts into the tray app.
file(GLOB sources "${CMAKE_CURRENT_LIST_DIR}/../../native/*.cpp" "${CMAKE_CURRENT_LIST_DIR}/../../native/*.h")
foreach(source IN LISTS sources)
  file(READ "${source}" code)
  if(code MATCHES "NIF_(INFO|TIP|SHOWTIP)|MessageBox|TaskDialog|Beep|PlaySound|ToastNotification")
    message(FATAL_ERROR "Unexpected user notification API in ${source}")
  endif()
endforeach()
