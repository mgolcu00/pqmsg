use super::*;

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqmsg-store-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.join("db")
}

#[test]
fn put_get_scan_delete_and_reopen() {
    let path = tmp("basic");
    let s = Store::open(&path, Options::default()).unwrap();
    let mut b = Batch::new();
    b.put("u/1", "alice").put("u/2", "bob").put("v/1", "x");
    s.commit(b).unwrap();
    assert_eq!(s.get(b"u/1").unwrap(), b"alice");
    assert_eq!(s.scan(b"u/").len(), 2);
    assert_eq!(s.count(b"v/"), 1);
    s.commit(Batch::new().delete("u/1").clone()).unwrap();
    s.close();

    let s = Store::open(&path, Options::default()).unwrap();
    assert_eq!(s.get(b"u/1"), None);
    assert_eq!(s.get(b"u/2").unwrap(), b"bob");
    assert_eq!(s.stats().keys, 2);
}

#[test]
fn torn_tail_is_cut_off() {
    let path = tmp("torn");
    let s = Store::open(&path, Options::default()).unwrap();
    s.commit(Batch::new().put("a", "1").clone()).unwrap();
    s.commit(Batch::new().put("b", "2").clone()).unwrap();
    s.close();

    // Simulate a crash in the middle of the last record.
    let len = fs::metadata(&path).unwrap().len();
    OpenOptions::new().write(true).open(&path).unwrap().set_len(len - 3).unwrap();

    let s = Store::open(&path, Options::default()).unwrap();
    assert_eq!(s.get(b"a").unwrap(), b"1");
    assert_eq!(s.get(b"b"), None);
    s.commit(Batch::new().put("c", "3").clone()).unwrap();
    s.close();
    let s = Store::open(&path, Options::default()).unwrap();
    assert_eq!(s.get(b"c").unwrap(), b"3");
}

#[test]
fn corrupt_record_stops_replay() {
    let path = tmp("corrupt");
    let s = Store::open(&path, Options::default()).unwrap();
    s.commit(Batch::new().put("a", "1").clone()).unwrap();
    s.commit(Batch::new().put("b", "2").clone()).unwrap();
    s.close();
    let mut data = fs::read(&path).unwrap();
    let last = data.len() - 1;
    data[last] ^= 0xff;
    fs::write(&path, &data).unwrap();
    let s = Store::open(&path, Options::default()).unwrap();
    assert_eq!(s.get(b"a").unwrap(), b"1");
    assert_eq!(s.get(b"b"), None);
}

#[test]
fn rejects_foreign_files() {
    let path = tmp("foreign");
    fs::write(&path, b"hello world, not a db").unwrap();
    assert!(Store::open(&path, Options::default()).is_err());
}

#[test]
fn transactions_see_their_own_writes() {
    let path = tmp("tx");
    let s = Store::open(&path, Options::default()).unwrap();
    s.commit(Batch::new().put("q/1", "a").put("q/2", "b").clone()).unwrap();
    let popped = s.transact(
        |tx| {
            let first = tx.scan(b"q/", 1).pop().unwrap();
            tx.delete(first.0.clone());
            tx.put("q/3", "c");
            (first.1, tx.scan(b"q/", 10).len())
        },
        None,
    );
    assert_eq!(popped, (b"a".to_vec(), 2));
    assert_eq!(s.count(b"q/"), 2);
}

#[test]
fn compaction_keeps_data_and_shrinks_the_log() {
    let path = tmp("compact");
    let opts = Options { sync: Sync::Never, compact_ratio: 2, compact_min: 64 << 10 };
    let s = Store::open(&path, opts.clone()).unwrap();
    for round in 0..200u32 {
        let mut b = Batch::new();
        for i in 0..20u32 {
            b.put(format!("k/{i:04}"), vec![round as u8; 100]);
        }
        s.commit(b).unwrap();
    }
    let st = s.stats();
    assert!(st.compactions > 0, "{st:?}");
    s.close();
    let size = fs::metadata(&path).unwrap().len();
    assert!(size < 200 * 20 * 110, "log was not compacted: {size} bytes");
    let s = Store::open(&path, opts).unwrap();
    assert_eq!(s.count(b"k/"), 20);
    assert_eq!(s.get(b"k/0007").unwrap(), vec![199u8; 100]);
}

#[test]
fn concurrent_writers_group_commit() {
    let path = tmp("concurrent");
    let s = Store::open(&path, Options::default()).unwrap();
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let s = s.clone();
            thread::spawn(move || {
                for i in 0..200 {
                    s.commit(Batch::new().put(format!("t{t}/{i:04}"), "v").clone()).unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let st = s.stats();
    assert_eq!(st.keys, 1600);
    assert_eq!(st.batches_written, 1600);
    assert!(st.syncs <= 1600);
    s.close();
    let s = Store::open(&path, Options::default()).unwrap();
    assert_eq!(s.stats().keys, 1600);
}
