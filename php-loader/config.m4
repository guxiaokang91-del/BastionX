PHP_ARG_ENABLE([bastionx_loader],
  [whether to enable BastionX PHP encrypted file loader],
  [AS_HELP_STRING([--enable-bastionx_loader],
    [Enable BastionX Loader extension])],
  [no])

if test "$PHP_BASTIONX_LOADER" != "no"; then
  PHP_REQUIRE_CXX()
  PHP_ADD_LIBRARY(stdc++, 1, BASTIONX_LOADER_SHARED_LIBADD)
  PHP_SUBST(BASTIONX_LOADER_SHARED_LIBADD)
  PHP_ADD_INCLUDE([$abs_srcdir/../cpp])
  PHP_NEW_EXTENSION(bastionx_loader, bastionx_loader.cpp ../cpp/BastionX.cpp, $ext_shared,, -std=c++17 -O2)
fi
