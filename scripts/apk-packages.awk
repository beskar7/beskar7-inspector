# One line per installed Alpine package, read from /lib/apk/db/installed: stage,
# package, version, architecture, origin, aports commit, apk checksum (C:) and
# licence. The checksum pins the package contents. Exits 1 on an empty database or
# a record without name, version or checksum.
#
# Usage: awk -v stage=NAME -f scripts/apk-packages.awk /lib/apk/db/installed
BEGIN { RS = ""; FS = "\n"; OFS = "\t" }
{
    p = v = a = o = c = k = l = ""
    for (i = 1; i <= NF; i++) {
        t = substr($i, 1, 2); x = substr($i, 3)
        if (t == "P:") p = x; else if (t == "V:") v = x; else if (t == "A:") a = x
        else if (t == "o:") o = x; else if (t == "c:") c = x; else if (t == "C:") k = x
        else if (t == "L:") l = x
    }
    if (p == "" || v == "" || k == "") { bad = 1; next }
    print stage, p, v, a, o, c, k, l | "sort"
}
END { close("sort"); if (bad || NR == 0) exit 1 }
