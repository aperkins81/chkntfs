# Packaging chkntfs (AUR / Arch / CachyOS)

## Runtime dependencies

The `chkntfs` binary only needs `gcc-libs` (and libc). It does **not** link
against `libntfs-3g`. `ntfs-3g` is listed as an **optdepend** so users can
mount/probe volumes after repair; fixture scripts also use it.

## Prepare upstream for AUR

1. Replace `CHANGE_ME` in `Cargo.toml` (`repository` / `homepage`) and in
   `dist/aur/PKGBUILD` (`url`, Maintainer email).
2. Create a **public** git repository (GitHub/GitLab/Codeberg — AUR needs a
   fetchable `source=`). Cursor-hosted repos are private and are **not**
   suitable as the AUR source URL.
3. Commit all work on `master`/`main`, then tag the release:

   ```sh
   git tag -a v0.1.0 -m "chkntfs 0.1.0"
   git push origin master
   git push origin v0.1.0
   ```

4. Confirm the release tarball URL works:

   `https://github.com/USER/chkntfs/archive/refs/tags/v0.1.0.tar.gz`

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
   git commit -m "Initial import: chkntfs 0.1.0"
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
