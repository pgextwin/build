import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

file=Path(__file__).resolve().parents[1]/"collect-redistribution-notice.py"
spec=importlib.util.spec_from_file_location("collector",file)
collector=importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

class NoticeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.cache=self.root/"cargo"/"registry"/"cache"/"index-fixture"
        self.cache.mkdir(parents=True)
        self.root_id="path+file:///fixture/pg_parquet#0.6.2"
        self.pkg_id="registry-fixture#runtime@1.0.0"
        self.metadata={"resolve":{"root":self.root_id},"packages":[
            {"name":"pg_parquet","version":"0.6.2","source":None,"id":self.root_id,"manifest_path":"/fixture/pg_parquet/Cargo.toml"},
            {"name":"runtime","version":"1.0.0","source":collector.REGISTRY,"id":self.pkg_id,"manifest_path":"/fixture/runtime/Cargo.toml","license":"MIT OR Apache-2.0","license_file":None},
            {"name":"build-only","version":"2.0.0","source":collector.REGISTRY,"id":"build","manifest_path":"/fixture/build/Cargo.toml","license":"MIT","license_file":None},
        ]}
        self.tree="pg_parquet v0.6.2 (/fixture/pg_parquet)\nruntime v1.0.0\nruntime v1.0.0 (*)\n"
        self.lock=self.root/"Cargo.lock"
        self.old_pin=collector.LOCK_SHA
        self.addCleanup(setattr,collector,"LOCK_SHA",self.old_pin)
    def make_archive(self,files,symlink=None):
        dest=self.cache/"runtime-1.0.0.crate"
        with tarfile.open(dest,"w:gz") as tf:
            for name,body in files.items():
                t=tarfile.TarInfo("runtime-1.0.0/"+name)
                t.size=len(body)
                tf.addfile(t,io.BytesIO(body))
            if symlink:
                t=tarfile.TarInfo("runtime-1.0.0/"+symlink)
                t.type=tarfile.SYMTYPE
                t.linkname="elsewhere"
                tf.addfile(t)
        digest=collector.file_sha(dest)
        self.lock.write_text(
            'version = 4\n[[package]]\nname = "pg_parquet"\nversion = "0.6.2"\n'
            '[[package]]\nname = "runtime"\nversion = "1.0.0"\n'
            f'source = "{collector.REGISTRY}"\nchecksum = "{digest}"\n'
            '[[package]]\nname = "build-only"\nversion = "2.0.0"\n'
            f'source = "{collector.REGISTRY}"\nchecksum = "{("0"*64)}"\n',
            encoding="utf-8")
        collector.LOCK_SHA=collector.file_sha(self.lock)
        return dest
    def collect(self):
        return collector.collect(self.metadata,self.tree,self.lock,self.root/"cargo")
    def test_locked_target_graph_and_original_multiple_notices(self):
        data={"LICENSE-MIT":b"original MIT\r\n","LICENSE-APACHE":b"original Apache\n",
              "src/vendor/NOTICE":b"original nested notice\n","src/lib.rs":b"not uploaded"}
        self.make_archive(data)
        rows,groups,missing=self.collect()
        self.assertEqual(missing,[])
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["licenseExpression"],"MIT OR Apache-2.0")
        self.assertFalse(rows[0]["licenseSelectionMade"])
        self.assertEqual({m["sha256"] for m in rows[0]["members"]},{collector.sha(data[x]) for x in ("LICENSE-MIT","LICENSE-APACHE","src/vendor/NOTICE")})
        rendered=collector.render(rows,groups,False)
        self.assertIn(data["LICENSE-MIT"],rendered)
        self.assertIn(data["src/vendor/NOTICE"],rendered)
        self.assertNotIn(data["src/lib.rs"],rendered)
        self.assertNotIn(b"/fixture",rendered)
        self.assertNotIn(b"build-only",rendered)
        self.assertEqual(rendered,collector.render(*self.collect()[:2],False))
    def test_wrong_archive_hash_is_missing(self):
        path=self.make_archive({"LICENSE":b"original\n"})
        path.write_bytes(b"tampered")
        rows,groups,missing=self.collect()
        self.assertEqual(len(missing),1)
        self.assertFalse(groups)
        self.assertNotIn("members",rows[0])
        self.assertIn(b"INCOMPLETE CANDIDATE",collector.render(rows,groups,True))
    def test_no_license_text_or_notice_only_is_missing(self):
        self.make_archive({"NOTICE":b"only attribution\n","src/lib.rs":b"code"})
        rows,groups,missing=self.collect()
        self.assertEqual(len(missing),1)
        self.assertFalse(groups)
    def test_declared_nonstandard_license_file(self):
        self.metadata["packages"][1]["license"]=None
        self.metadata["packages"][1]["license_file"]="legal/terms"
        self.make_archive({"legal/terms":b"original copyright terms\n"})
        rows,groups,missing=self.collect()
        self.assertEqual(missing,[])
        self.assertEqual(rows[0]["declaredLicenseFile"],"legal/terms")
        self.assertEqual(len(groups),1)
    def test_declared_file_escape_rejected(self):
        self.metadata["packages"][1]["license_file"]="../outside"
        self.make_archive({"LICENSE":b"original\n"})
        _,_,missing=self.collect()
        self.assertEqual(len(missing),1)
        self.assertNotIn("outside",missing[0]["reason"])
    def test_symlink_notice_rejected(self):
        self.make_archive({"LICENSE":b"original\n"},symlink="NOTICE")
        _,groups,missing=self.collect()
        self.assertEqual(len(missing),1)
        self.assertFalse(groups)
    def test_fixed_lock_mismatch_rejected(self):
        self.make_archive({"LICENSE":b"original\n"})
        self.lock.write_text("wrong")
        with self.assertRaisesRegex(ValueError,"Cargo.lock mismatch"):
            self.collect()
    def test_unknown_tree_entry_and_no_path_leak(self):
        self.make_archive({"LICENSE":b"original\n"})
        self.tree+="unresolved v3.0.0\n"
        rows,groups,missing=self.collect()
        self.assertEqual(len(missing),1)
        self.assertEqual(missing[0]["name"],"unresolved")
        self.assertNotIn("/fixture",json.dumps(rows+missing))
        self.assertIn(b"INCOMPLETE CANDIDATE",collector.render(rows,groups,True))

    def make_fallback(self):
        repo="https://example.invalid/runtime"
        commit="a"*40
        vcs=json.dumps({"git":{"sha1":commit},"path_in_vcs":"crate"}).encode()
        manifest=b'[package]\nname="runtime"\nversion="1.0.0"\nlicense="MIT OR Apache-2.0"\nrepository="https://example.invalid/runtime"\n'
        crate=self.make_archive({".cargo_vcs_info.json":vcs,"Cargo.toml":manifest,"src/lib.rs":b"fixture"})
        body=b"original upstream license\n"
        digest=collector.sha(body)
        blob=hashlib.sha1(f"blob {len(body)}".encode()+b"\x00"+body).hexdigest()
        return {"lockSha256":collector.LOCK_SHA,"texts":{digest:body.decode()},"packages":[
            {"name":"runtime","version":"1.0.0","crateSha256":collector.file_sha(crate),
             "licenseExpression":"MIT OR Apache-2.0","repository":repo,"sourceCommit":commit,
             "pathInVcs":"crate","noticeCommit":commit,"relationship":"exact-crate-vcs-commit-ancestor-license",
             "members":[{"path":"LICENSE","gitBlob":blob,"bytes":len(body),"sha256":digest,"url":repo+"/LICENSE"}]}]}
    def test_verified_exact_upstream_fallback(self):
        evidence=self.make_fallback()
        rows,groups,missing=collector.collect(self.metadata,self.tree,self.lock,self.root/"cargo",evidence)
        self.assertEqual(missing,[])
        self.assertEqual(len(groups),1)
        self.assertEqual(rows[0]["upstreamNoticeEvidence"]["sourceCommit"],"a"*40)
        self.assertIn(b"original upstream license",collector.render(rows,groups,False))
    def test_upstream_fallback_tampered_text_rejected(self):
        evidence=self.make_fallback()
        key=next(iter(evidence["texts"]));evidence["texts"][key]="tampered"
        rows,groups,missing=collector.collect(self.metadata,self.tree,self.lock,self.root/"cargo",evidence)
        self.assertEqual(len(missing),1)
        self.assertFalse(groups)
    def test_upstream_fallback_wrong_vcs_rejected(self):
        evidence=self.make_fallback()
        evidence["packages"][0]["sourceCommit"]="b"*40
        rows,groups,missing=collector.collect(self.metadata,self.tree,self.lock,self.root/"cargo",evidence)
        self.assertEqual(len(missing),1)
        self.assertFalse(groups)

if __name__=="__main__":
    unittest.main(verbosity=2)
