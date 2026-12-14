# Packaging the collector for Linux hosts

The collector is the same `vera` binary. For hosts where you would rather install than copy over SSH:

    dotnet publish src/Vera.Cli -c Release -r linux-x64 --self-contained -p:PublishSingleFile=true -o pkg/usr/lib/vera
    cp -r config pkg/usr/lib/vera/
    mkdir -p pkg/DEBIAN pkg/usr/bin && ln -s /usr/lib/vera/vera pkg/usr/bin/vera
    printf 'Package: vera\nVersion: 0.3.0\nArchitecture: amd64\nMaintainer: you\nDescription: VERA read-only access audit collector\n' > pkg/DEBIAN/control
    dpkg-deb --build pkg vera_0.3.0_amd64.deb

For RHEL-family hosts, wrap the same folder with `fpm -s dir -t rpm` or an equivalent spec file.
Grant the auditor a sudo rule for the collector only:

    auditor ALL=(root) NOPASSWD: /usr/lib/vera/vera collect *
