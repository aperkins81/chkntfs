# Packaging chkntfs (AUR / Arch / CachyOS)

## Runtime dependencies

The `chkntfs` binary links `glibc` and `libgcc` (`libgcc_s`). It does **not**
link against `libntfs-3g`, and it does not need the `gcc-libs` meta package.
`ntfs-3g` is listed as an **optdepend** so users can mount/probe volumes after
repair; fixture scripts also use it.

## Prepare upstream for AUR

1. Create a **public** git repository at
   `https://github.com/aperkins81/chkntfs` (AUR needs a fetchable `source=`).
   Cursor-hosted remotes are private and are **not** suitable as the AUR
   source URL.
2. Commit all work on `master`/`main`, then tag the release:

   ```sh
   git tag -a v0.6.0 -m "chkntfs 0.6.0"
   git push origin master
   git push origin v0.6.0
   ```

3. Confirm the release tarball URL works:

   `https://github.com/aperkins81/chkntfs/archive/refs/tags/v0.6.0.tar.gz`

## Build and test the package locally

```sh
cd dist/aur
# after the tag exists:
updpkgsums                 # fills sha256sums
makepkg -s
namcap PKGBUILD chkntfs-*.pkg.tar.zst
makepkg --printsrcinfo > .SRCINFO
```

Optional clean chroot (closest to reviewer builds):

```sh
extra-x86_64-build   # from the Arch `devtools` package
```

## Submit to the AUR

1. Create an account at https://aur.archlinux.org and add your SSH key.
2. Clone the empty AUR repo and copy packaging files:

   ```sh
   git clone ssh://aur@aur.archlinux.org/chkntfs.git aur-chkntfs
   cp dist/aur/PKGBUILD dist/aur/.SRCINFO aur-chkntfs/
   cd aur-chkntfs
   git add PKGBUILD .SRCINFO
   git commit -m "chkntfs 0.1.1"
   git push
   ```

3. Open https://aur.archlinux.org/packages/chkntfs and check the page renders.

## CachyOS

Users install via AUR helpers (`paru`/`yay`). No separate CachyOS package is
required for v1; the same PKGBUILD works.

## What not to put in the PKGBUILD

- Do not mount NTFS images or run `tests/make_fixtures.sh` in `check()`.
- Do not `cargo install` into the package dir; use `cargo build` + `install`.
- Do not add `ntfs-3g` to `depends` unless you intentionally want every
  install to pull FUSE/ntfs-3g (prefer `optdepends`).
