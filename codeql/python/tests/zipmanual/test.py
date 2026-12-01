import os, zipfile


def manual(zip_path, dest):
    # Hand-rolled extraction: member name from the archive builds the write
    # path directly, bypassing zipfile's own sanitization. The query's source
    # is the zip member (namelist), so no HTTP/remote source is needed here.
    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            target = os.path.join(dest, name)      # flagged: manual extraction
            with open(target, "wb") as out:        # flagged: open on built path
                out.write(z.read(name))


def safe_extractall(zip_path, dest):
    with zipfile.ZipFile(zip_path) as z:
        z.extractall(dest)                          # NOT flagged: stdlib sanitizes
