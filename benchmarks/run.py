"""New measurements of the supplied source, not historical research data."""
import csv, tempfile, pathlib, sys, random, time, platform, json, hashlib, statistics
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import app
import Crypto
out = pathlib.Path(__file__).resolve().parent
rows = []
rng = random.Random(42)
with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    for attr, rel in {'DB_DIR':'database','PASSWD_FILE':'database/passwd','STORAGE_DIR':'storage','CHUNKS_DIR':'storage/chunks','DECRYPTED_DIR':'storage/decrypted','METADATA_DIR':'storage/metadata','FILES_JSON':'storage/metadata/files.json','MASTER_LIST':'storage/metadata/master_list.json'}.items():
        setattr(app, attr, str(root / rel))
    app.ensure_dirs()
    user = 'researcher'
    assert app.core_signup(user, 'Synthetic123!'.replace('!', '@'))[0]
    assert app.core_login(user, 'Synthetic123@')
    for size in [16,256,1024,2048,5120,10240,51200,102400,512000,1048576]:
        for trial in range(1,6):
            text = ''.join(rng.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=size))
            name = 'sample'
            def measure(operation, fn, check):
                start = time.perf_counter_ns(); result = fn(); elapsed = time.perf_counter_ns()-start
                if not check(result): raise RuntimeError(f'{operation} failed: {result!r}')
                rows.append(dict(size_bytes=size, trial=trial, operation=operation, elapsed_ms=elapsed/1e6))
            measure('create',lambda: app.core_create(user,name,text),lambda r:r[0])
            measure('encrypt',lambda: app.core_encrypt(user,name),lambda r:r[0])
            measure('decrypt',lambda: app.core_decrypt(user,name),lambda r:r==(text,None))
            measure('integrity',lambda: app.core_integrity(user,name),lambda r:r[0])
            measure('read',lambda: app.core_read(user,name,0,16),lambda r:r==(text[:16],None))
            measure('write',lambda: app.core_write(user,name,0,'X'),lambda r:r[0])
            assert app.core_read(user,name,0,1)==('X',None)
            measure('delete',lambda: app.core_delete(user,name),lambda r:r[0])
with (out/'new_raw_runs.csv').open('w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
with (out/'new_summary.csv').open('w',newline='') as f:
    w=csv.writer(f); w.writerow(['size_bytes','operation','n','mean_ms','sample_sd_ms'])
    for size,op in sorted({(r['size_bytes'],r['operation']) for r in rows}):
        vals=[r['elapsed_ms'] for r in rows if r['size_bytes']==size and r['operation']==op]; w.writerow([size,op,len(vals),statistics.mean(vals),statistics.stdev(vals)])
(out/'new_environment.json').write_text(json.dumps(dict(platform=platform.platform(),python=sys.version,crypto=Crypto.__version__,source_sha256=hashlib.sha256(pathlib.Path(app.__file__).read_bytes()).hexdigest(),seed=42),indent=2))
