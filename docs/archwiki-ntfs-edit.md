# Proposed ArchWiki edit: [NTFS](https://wiki.archlinux.org/title/NTFS)

You need to be logged into the ArchWiki to save this. Open the page → **Edit** (or edit the dirty-mount section) → paste the change → use the summary below.

## Recommended change (Troubleshooting)

In section **Unable to mount with ntfs3 with partition marked dirty**, replace the last paragraph:

**Current:**

```wiki
You can try passing the {{ic|--clear-dirty}} argument to {{man|8|ntfsfix}} to clean it. [https://bbs.archlinux.org/viewtopic.php?id=271650]
```

**Proposed:**

```wiki
You can try passing the {{ic|--clear-dirty}} argument to {{man|8|ntfsfix}} to clean it. [https://bbs.archlinux.org/viewtopic.php?id=271650] Prefer clearing the dirty flag over mounting with {{ic|force}}. {{AUR|chkntfs}} can report what is wrong and clear the dirty flag (and apply other safe structural repairs) after a dry-run:

 # chkntfs check /dev/''sdxY''
 # chkntfs fix /dev/''sdxY''          # dry-run plan
 # chkntfs fix /dev/''sdxY'' --yes    # apply
```

## Optional intro tweak (only if editors want a package mention earlier)

In the first bullet about **ntfs3** utilities, after mentioning `ntfsprogs`:

**Current fragment:**

```wiki
To format partitions and perform maintenance, you can [[install]] the {{Pkg|ntfsprogs}} package from [[NTFS-3G]] or use a Windows machine.
```

**Proposed:**

```wiki
To format partitions and perform maintenance, you can [[install]] the {{Pkg|ntfsprogs}} package from [[NTFS-3G]], use {{AUR|chkntfs}} to check/repair a volume from Linux, or use a Windows machine.
```

Skip this optional line if you want the smallest possible first edit; the troubleshooting change alone is enough.

## Edit summary (paste into the wiki form)

```
Mention chkntfs AUR as Linux-side alternative for dirty ntfs3 volumes
```

## Notes

- `{{AUR|chkntfs}}` is the standard ArchWiki markup for https://aur.archlinux.org/packages/chkntfs
- Keep tone factual; do not claim chkntfs replaces chkdsk or Windows for all repairs
- After saving, check the rendered page for the AUR package link
