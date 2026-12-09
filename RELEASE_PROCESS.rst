This is a list of things I do when getting a release ready, mostly
here for me to follow when doing a release.

When ready for a release, change the version in configure.ac,
meson.build, and ser2net.iss

Then do a "make distcheck" and you have a tar file.  Do a signed tag
and push it up.

For windows, use the following configuration::

  ../configure --sbindir=/Ser2Net/bin --libexecdir=/Ser2Net/bin --mandir=/Ser2Net/man \
      --includedir=/Ser2Net/include --prefix=/Ser2Net \
      CPPFLAGS="-I$HOME/install/Gensio/include -I$HOME/install/libxcrypt/include" \
      LDFLAGS="-L$HOME/install/Gensio/lib -L$HOME/install/libxcrypt/lib"

Where gensio is already installed there.  Then make and install::

  make install DESTDIR=$HOME/install

Then use the Inno Setup Compiler to compile ser2net into an executable
installer using the ser2net.iss file.
