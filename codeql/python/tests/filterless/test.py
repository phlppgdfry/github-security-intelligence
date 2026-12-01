import tarfile

def vuln(path, dest):
    t = tarfile.open(path)
    t.extractall(dest)                       # flagged

def safe(path, dest):
    with tarfile.open(path) as t:
        t.extractall(dest, filter="data")    # not flagged
