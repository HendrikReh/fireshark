CREATE TABLE generation(
 id TEXT PRIMARY KEY, decoder_version INTEGER, field_version INTEGER,
 filter_version INTEGER, rules_version TEXT, facts TEXT, checksum BLOB
) WITHOUT ROWID;
CREATE TABLE segments(
 segment INTEGER PRIMARY KEY, path TEXT UNIQUE, stamp TEXT, sha TEXT, bytes INTEGER, frames INTEGER,
 decoded INTEGER, streams INTEGER, drops INTEGER, first_ns INTEGER, last_ns INTEGER
);
CREATE TABLE contexts(id INTEGER PRIMARY KEY, origin TEXT UNIQUE);
CREATE TABLE frames(
 seg INTEGER, number INTEGER, packet INTEGER, stream INTEGER, ts INTEGER,
 record INTEGER, head INTEGER, cap INTEGER, wire INTEGER, context INTEGER, ticks INTEGER, error TEXT,
 src TEXT, dst TEXT, port INTEGER, issue INTEGER, unknown INTEGER, clear TEXT,
 dns TEXT, long_label INTEGER, txt INTEGER, nx INTEGER, replay INTEGER NOT NULL, hello BLOB,
 PRIMARY KEY(seg,number)
) WITHOUT ROWID;
CREATE INDEX by_packet ON frames(seg,packet);
CREATE INDEX by_host ON frames(seg,src,dst);
CREATE INDEX stream_frames ON frames(seg,stream,number);
CREATE TABLE flows(
 seg INTEGER, stream INTEGER, tuple TEXT, state TEXT, summary TEXT,
 PRIMARY KEY(seg,stream)
) WITHOUT ROWID;
CREATE INDEX latest ON flows(seg,tuple,stream DESC);
CREATE INDEX timeline ON frames(coalesce(ts,-1),seg,number);
CREATE TABLE tags(
 kind TEXT, value TEXT, time_key INTEGER, seg INTEGER, number INTEGER, roles INTEGER,
 PRIMARY KEY(kind,value,time_key,seg,number)
) WITHOUT ROWID;
CREATE INDEX frame_tags ON tags(seg,number,kind,value);
