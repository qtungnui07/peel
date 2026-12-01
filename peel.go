// Unwrapper: bóc các lớp obfuscation/đóng gói — tĩnh 100%, không thực thi.
// Pipeline IN-MEMORY: mọi xử lý chạy trên RAM (tránh bị Windows Defender
// block khi đọc lại file vừa ghi ra đĩa); artifact vẫn được ghi ra thư mục
// kết quả để xem tay.
// Hỗ trợ: gzexe, gzip, bzip2, zip, tar, __ARCHIVE_BELOW__, base64 blob,
// chuỗi octal/hex, PowerShell -enc, ELF/PE/archive nhúng phía sau file.
// Hỗ trợ: gzexe, gzip, bzip2, zip, tar, 7z, xz, rar, __ARCHIVE_BELOW__,
// base64 blob, chuỗi octal/hex, PowerShell -enc, ELF/PE/archive nhúng phía sau file.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mholt/archiver/v3"
	sevenzip "github.com/bodgit/sevenzip"
)

type Peeler struct {
	Out      string // thư mục kết quả (artifact ghi ở đây để xem tay)
	MaxDepth int
	MaxSize  int64 // cap mỗi artifact
	Budget   int64 // tổng byte được phép trích xuất
	Seen     map[string]bool      // artifact đã ghi đĩa (theo SHA)
	Processed map[string]bool     // nội dung đã quét logic (theo SHA) — chống carve lặp
	Counter  int
	Res      *Result
	Quiet    bool
}

func NewPeeler(out string, maxDepth int, maxSize int64, res *Result, quiet bool) *Peeler {
	return &Peeler{
		Out:       out,
		MaxDepth:  maxDepth,
		MaxSize:   maxSize,
		Budget:    1 << 30, // ngân sách tổng 1GB
		Seen:      map[string]bool{},
		Processed: map[string]bool{},
		Res:       res,
		Quiet:     quiet,
	}
}

func (p *Peeler) log(format string, v ...interface{}) {
	if !p.Quiet {
		fmt.Printf("  "+format+"\n", v...)
	}
}

// debugPhase: log giai đoạn ra stderr (flush ngay) để tối ưu hiệu năng.
var debugPhase = os.Getenv("PEEL_DEBUG") != ""

func (p *Peeler) phase(name string) {
	if debugPhase {
		fmt.Fprintln(os.Stderr, "[phase]", name)
	}
}

// Process xử lý 1 lớp dữ liệu (in-memory): nhận dạng → phân tích → bóc → đệ quy.
func (p *Peeler) Process(label string, data []byte, depth int) {
	if depth > p.MaxDepth {
		p.Res.AddNote(fmt.Sprintf("đạt giới hạn depth=%d tại %s", p.MaxDepth, label))
		return
	}
	if p.Budget <= 0 {
		p.Res.AddNote("hết ngân sách trích xuất")
		return
	}
	if len(data) == 0 {
		return
	}

	// nội dung y hệt đã từng quét → bỏ qua (carve đệ quy sinh ra các slice
	// trùng cha — không quét lại, nếu không cây carve nổ combinatorial)
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	if depth > 0 {
		if p.Processed[sum] {
			p.phase("skip-dup " + label)
			return
		}
	}
	p.Processed[sum] = true

	if depth == 0 {
		p.Res.FileType = guessFileType(data)
	}

	// 1) định dạng đóng gói ở đầu dữ liệu → giải nén rồi xử lý nội dung
	if p.tryHeadFormats(label, data, depth) {
		return
	}

	// 2) phân tích theo loại
	if looksText(data) {
		p.processText(label, data, depth)
	} else {
		p.processBinary(label, data, depth)
	}

	// 3) dữ liệu nhúng phía sau (script kèm gzip, binary kèm ELF...)
	p.scanEmbedded(label, data, depth)
}

// ─── định dạng ở đầu dữ liệu ───

func (p *Peeler) tryHeadFormats(label string, data []byte, depth int) bool {
	// gzip
	if bytes.HasPrefix(data, []byte{0x1f, 0x8b, 0x08}) {
		if out, err := gunzipAll(data, p.MaxSize); err == nil {
			p.log("↑ %s: gzip → giải nén được %d byte", label, len(out))
			p.saveArtifact("gzip", label, out, depth+1)
			p.Process(label+" (gunzip)", out, depth+1)
			return true
		}
	}

	// bzip2 ("BZh" + 1..9)
	if bytes.HasPrefix(data, []byte("BZh")) && len(data) > 4 && data[3] >= '1' && data[3] <= '9' {
		out := readAllLimit(bzip2.NewReader(bytes.NewReader(data)), p.MaxSize)
		if len(out) > 16 {
			p.log("↑ %s: bzip2 → %d byte", label, len(out))
			p.saveArtifact("bzip2", label, out, depth+1)
			p.Process(label+" (bunzip2)", out, depth+1)
			return true
		}
	}

	// zip
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		if p.explodeZip(label, data, depth+1) {
			return true
		}
	}

	// tar (magic "ustar" ở offset 257)
	if len(data) > 262 && string(data[257:262]) == "ustar" {
		if p.explodeTar(label, data, depth+1) {
			return true
		}
	}

	// 7z / xz / rar: stdlib không có decoder → ghi chú, dừng bóc
	if bytes.HasPrefix(data, []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}) {
		p.Res.AddNote(label + ": container 7z — không giải được bằng stdlib, xem tay")
		return true
	}
	if bytes.HasPrefix(data, []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}) {
		p.Res.AddNote(label + ": xz — không giải được bằng stdlib, xem tay")
		return true
	}
	if bytes.HasPrefix(data, []byte("Rar!\x1a\x07")) {
		p.Res.AddNote(label + ": RAR — không giải được bằng stdlib, xem tay")
	// 7z
	if bytes.HasPrefix(data, []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}) {
		if p.explode7z(label, data, depth+1) {
			return true
		}
		p.Res.AddNote(label + ": 7z — không giải được, xem tay")
		return true
	}

	// xz
	if bytes.HasPrefix(data, []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}) {
		if out := p.decompressXZ(data); len(out) > 16 {
			p.log("↑ %s: xz → %d byte", label, len(out))
			p.saveArtifact("xz", label, out, depth+1)
			p.Process(label+" (xz)", out, depth+1)
			return true
		}
		p.Res.AddNote(label + ": xz — giải nén thất bại, xem tay")
		return true
	}

	// rar
	if bytes.HasPrefix(data, []byte("Rar!\x1a\x07")) {
		if p.explodeRar(label, data, depth+1) {
			return true
		}
		p.Res.AddNote(label + ": RAR — không giải được, xem tay")
		return true
	}
	return false
}

func (p *Peeler) explode7z(label string, data []byte, depth int) bool {
	r, err := sevenzip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return false
	}
	p.log("↑ %s: 7z với %d entry", label, len(r.File))
	any := false
	for _, f := range r.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.UncompressedSize > uint64(p.MaxSize) {
			p.Res.AddNote(fmt.Sprintf("7z entry %s quá lớn (%dMB) — bỏ qua", f.Name, f.UncompressedSize>>20))
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		content := readAllLimit(rc, p.MaxSize)
		rc.Close()
		if len(content) == 0 {
			continue
		}
		p.saveArtifact("7z-entry", label+" → "+f.Name, content, depth)
		p.Process(label+" → "+f.Name, content, depth)
		any = true
		if p.Budget <= 0 {
			break
		}
	}
	return any
}

func (p *Peeler) decompressXZ(data []byte) []byte {
	var dst bytes.Buffer
	if err := archiver.NewXz().Decompress(bytes.NewReader(data), &dst); err != nil {
		return nil
	}
	out := dst.Bytes()
	if int64(len(out)) > p.MaxSize {
		out = out[:p.MaxSize]
	}
	return out
}

func (p *Peeler) explodeRar(label string, data []byte, depth int) bool {
	// archiver.Rar.Walk đọc từ path trên đĩa nên phải ghi tạm
	tmp := filepath.Join(p.Out, "layers", fmt.Sprintf("tmp-rar-%d.rar", p.Counter))
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return false
	}
	defer os.Remove(tmp)

	rar := archiver.NewRar()
	any := false
	err := rar.Walk(tmp, func(f archiver.File) error {
		if f.IsDir() {
			return nil
		}
		if f.FileInfo.Size() > p.MaxSize {
			p.Res.AddNote(fmt.Sprintf("rar entry %s quá lớn — bỏ qua", f.Name()))
			return nil
		}
		content := readAllLimit(f, p.MaxSize)
		if len(content) == 0 {
			return nil
		}
		p.saveArtifact("rar-entry", label+" → "+f.Name(), content, depth)
		p.Process(label+" → "+f.Name(), content, depth)
		any = true
		if p.Budget <= 0 {
			return fmt.Errorf("hết ngân sách")
		}
		return nil
	})
	if err != nil && !strings.Contains(err.Error(), "ngân sách") {
		return false
	}
	if any {
		p.log("↑ %s: rar đã giải các entry", label)
	}
	return any
}

// ─── text ───

func (p *Peeler) processText(label string, data []byte, depth int) {
	text := string(data)

	p.phase("scanRulesText " + label)
	scanRulesText(label, text, p.Res)
	p.phase("decodeTextLayers " + label)

	// chuỗi obfuscation → decode → quét
	for kind, decodedList := range decodeTextLayers(text) {
		for _, decoded := range decodedList {
			p.handleDecoded(kind, decoded, depth, label)
		}
	}

	// gzexe: stub + gzip bắt đầu tại một dòng
	p.phase("gzexe/marker " + label)
	if off, ok := gzexeSkip(data); ok {
		p.log("↑ %s: gzexe stub → gzip @byte %d", label, off)
		p.tryGunzipAt(label, data, off, depth, fmt.Sprintf("gzexe @byte %d", off))
	}

	// marker __ARCHIVE_BELOW__
	if off, ok := markerOffset(text, "__ARCHIVE_BELOW__"); ok {
		rest := data[off:]
		p.log("↑ %s: marker __ARCHIVE_BELOW__ → %d byte phía sau", label, len(rest))
		p.saveArtifact("marker-archive", label+" (__ARCHIVE_BELOW__)", rest, depth+1)
		p.Process(label+" (marker)", rest, depth+1)
	}
}

// handleDecoded: nội dung đã decode luôn đi qua Process để unwrap tiếp
// (gzip trong base64, base64 trong octal...); Process tự quét rule.
func (p *Peeler) handleDecoded(kind, decoded string, depth int, from string) {
	if len(decoded) < 16 {
		return
	}
	preview := trimMid(decoded, 120)
	p.Res.AddDecoded(fmt.Sprintf("[%s từ %s] %d byte: %s", kind, from, len(decoded), preview))

	if len(decoded) >= 512 {
		// ghi artifact để xem tay (nội dung binary gzip etc. cũng hữu ích)
		p.saveArtifact(kind, from+" (decoded)", []byte(decoded), depth+1)
	}
	p.Process(from+" ("+kind+")", []byte(decoded), depth+1)
}

// ─── binary ───

func (p *Peeler) processBinary(label string, data []byte, depth int) {
	p.phase("extractStrings " + label)
	strs := extractStrings(data, 6, 40000)
	p.phase(fmt.Sprintf("scanRulesStrings %s (%d strings)", label, len(strs)))

	// strings.txt để xem tay
	p.Counter++
	sName := fmt.Sprintf("layer%d-strings-%d.txt", depth, p.Counter)
	if err := os.WriteFile(filepath.Join(p.Out, "layers", sName),
		[]byte(strings.Join(strs, "\n")), 0o600); err == nil {
		p.Res.Layers = append(p.Res.Layers, Layer{Depth: depth, Kind: "strings",
			Note: label, Path: sName, Size: int64(len(strs))})
	}

	scanRulesStrings(label, strs, p.Res)
	mergeEndpoints(p.Res, extractEndpoints(strings.Join(strs, "\n")))

	// entropy: phát hiện khối nén/mã hóa
	p.phase("entropy+elf " + label)
	if len(data) > 64<<10 {
		maxE, _ := entropyScan(data, 4096)
		if maxE > 7.5 {
			p.Res.AddFinding(&ruleEntropy, label, fmt.Sprintf("entropy max = %.2f/8.00", maxE))
		}
	}

	// ELF/PE: metadata cho báo cáo (in-memory, không đọc đĩa)
	if bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}) {
		if note := describeELF(label, data); note != "" {
			p.Res.AddNote(note)
		}
		if depth == 0 {
			p.Res.FileType = "ELF binary"
		}
		return
	}
	if looksLikePE(data) {
		if note := describePE(label, data); note != "" {
			p.Res.AddNote(note)
		}
		if depth == 0 {
			p.Res.FileType = "PE executable"
		}
	}
}

// ─── dữ liệu nhúng phía sau ───

type magicDef struct {
	kind  string
	magic []byte
	check func(b []byte) bool
}

var embeddedMagics = []magicDef{
	{"gzip", []byte{0x1f, 0x8b, 0x08}, func(b []byte) bool { return len(b) > 4 && b[3]&0xE0 == 0 }},
	{"zip", []byte("PK\x03\x04"), nil},
	{"elf", []byte{0x7f, 'E', 'L', 'F'}, nil},
	{"7z", []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}, nil},
	{"xz", []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}, nil},
	{"rar", []byte("Rar!\x1a\x07"), nil},
	{"bzip2", []byte("BZh"), func(b []byte) bool { return len(b) > 4 && b[3] >= '1' && b[3] <= '9' }},
}

// scanEmbedded tìm định dạng nhúng tại offset > 0, tách xử lý tiếp.
// Chống nổ: validate ELF, cap tổng hit/file.
func (p *Peeler) scanEmbedded(label string, data []byte, depth int) {
	if depth > p.MaxDepth || p.Budget <= 0 {
		return
	}
	p.phase("scanEmbedded " + label)
	perMagic := map[string]int{}
	totalHits := 0
	for _, md := range embeddedMagics {
		from := 0
		p.phase("magic " + md.kind + " " + label)
		for {
			idx := bytes.Index(data[from:], md.magic)
			if idx < 0 {
				break
			}
			off := from + idx
			from = off + 1
			if off == 0 {
				continue // đầu dữ liệu đã xử lý
			}
			if perMagic[md.kind] >= 4 || totalHits >= 12 {
				break
			}
			if md.check != nil && !md.check(data[off:]) {
				continue
			}
			p.phase(fmt.Sprintf("hit %s @%d %s", md.kind, off, label))

			switch md.kind {
			case "gzip":
				perMagic[md.kind]++
				totalHits++
				p.tryGunzipAt(label, data, off, depth, fmt.Sprintf("gzip nhúng @0x%x", off))
			case "bzip2":
				perMagic[md.kind]++
				totalHits++
				out := readAllLimit(bzip2.NewReader(bytes.NewReader(data[off:])), p.MaxSize)
				if len(out) > 32 {
					p.log("↑ bzip2 nhúng @0x%x → %d byte", off, len(out))
					p.saveArtifact("bzip2", fmt.Sprintf("%s @0x%x", label, off), out, depth+1)
					p.Process(fmt.Sprintf("%s (bzip2 @0x%x)", label, off), out, depth+1)
				}
			case "zip":
				perMagic[md.kind]++
				totalHits++
				// slice đến cuối — zip central directory phải ở cuối mới đọc được
				p.explodeZip(fmt.Sprintf("%s (zip @0x%x)", label, off), data[off:], depth+1)
			case "elf":
				if !validELF(data[off:]) {
					continue // magic giả
				}
				perMagic[md.kind]++
				totalHits++
				sub := data[off:]
				p.log("↑ ELF nhúng @0x%x (%d byte)", off, len(sub))
				p.saveArtifact("carved-elf", fmt.Sprintf("%s @0x%x", label, off), sub, depth+1)
				p.Process(fmt.Sprintf("%s (ELF @0x%x)", label, off), sub, depth+1)
			default: // 7z/xz/rar: note + cắt có hạn để xem tay
				perMagic[md.kind]++
				totalHits++
				end := off + int(min64(int64(len(data)-off), 16<<20))
				sub := data[off:end]
				p.saveArtifact("carved-"+md.kind, fmt.Sprintf("%s @0x%x", label, off), sub, depth+1)
				p.Res.AddNote(fmt.Sprintf("%s: %s nhúng @0x%x — stdlib không decode được",
					label, md.kind, off))
			default: // 7z/xz/rar: thử decode với archiver, fallback sang carve
				perMagic[md.kind]++
				totalHits++
				sub := data[off:]
				switch md.kind {
				case "7z":
					p.log("↑ 7z nhúng @0x%x — thử giải nén", off)
					if !p.explode7z(fmt.Sprintf("%s (7z @0x%x)", label, off), sub, depth+1) {
						end := off + int(min64(int64(len(data)-off), 16<<20))
						p.saveArtifact("carved-7z", fmt.Sprintf("%s @0x%x", label, off), data[off:end], depth+1)
						p.Res.AddNote(fmt.Sprintf("%s: 7z nhúng @0x%x — giải nén thất bại", label, off))
					}
				case "xz":
					p.log("↑ xz nhúng @0x%x — thử giải nén", off)
					if out := p.decompressXZ(sub); len(out) > 16 {
						p.saveArtifact("xz", fmt.Sprintf("%s @0x%x", label, off), out, depth+1)
						p.Process(fmt.Sprintf("%s (xz @0x%x)", label, off), out, depth+1)
					} else {
						end := off + int(min64(int64(len(data)-off), 16<<20))
						p.saveArtifact("carved-xz", fmt.Sprintf("%s @0x%x", label, off), data[off:end], depth+1)
						p.Res.AddNote(fmt.Sprintf("%s: xz nhúng @0x%x — giải nén thất bại", label, off))
					}
				case "rar":
					p.log("↑ rar nhúng @0x%x — thử giải nén", off)
					if !p.explodeRar(fmt.Sprintf("%s (rar @0x%x)", label, off), sub, depth+1) {
						end := off + int(min64(int64(len(data)-off), 16<<20))
						p.saveArtifact("carved-rar", fmt.Sprintf("%s @0x%x", label, off), data[off:end], depth+1)
						p.Res.AddNote(fmt.Sprintf("%s: rar nhúng @0x%x — giải nén thất bại", label, off))
					}
				default:
					end := off + int(min64(int64(len(data)-off), 16<<20))
					p.saveArtifact("carved-"+md.kind, fmt.Sprintf("%s @0x%x", label, off), data[off:end], depth+1)
					p.Res.AddNote(fmt.Sprintf("%s: %s nhúng @0x%x — không decode được", label, md.kind, off))
				}
			}
			if p.Budget <= 0 || totalHits >= 12 {
				return
			}
		}
	}

	// PE nhúng: MZ + validate e_lfanew
	if !looksText(data) {
		from := 2
		hits := 0
		for hits < 4 && totalHits < 12 {
			idx := bytes.Index(data[from:], []byte("MZ"))
			if idx < 0 {
				break
			}
			off := from + idx
			from = off + 2
			if looksLikePE(data[off:]) {
				hits++
				totalHits++
				sub := data[off:]
				p.log("↑ PE nhúng @0x%x (%d byte)", off, len(sub))
				p.saveArtifact("carved-pe", fmt.Sprintf("%s @0x%x", label, off), sub, depth+1)
				p.Process(fmt.Sprintf("%s (PE @0x%x)", label, off), sub, depth+1)
			}
		}
	}
}

// tryGunzipAt: gunzip từ offset trong dữ liệu (in-memory).
func (p *Peeler) tryGunzipAt(label string, data []byte, off int, depth int, note string) {
	p.phase(fmt.Sprintf("gunzip @%d begin %s", off, label))
	out, err := gunzipAll(data[off:], p.MaxSize)
	p.phase(fmt.Sprintf("gunzip @%d done (%d byte, err=%v)", off, len(out), err))
	if err != nil || len(out) < 16 {
		return // magic giả / dữ liệu hỏng — bỏ qua lặng lẽ
	}
	p.log("  → giải gzip @%d được %d byte", off, len(out))
	p.saveArtifact("gzip", fmt.Sprintf("%s %s", label, note), out, depth+1)
	p.Process(fmt.Sprintf("%s (gzip @%d)", label, off), out, depth+1)
}

// saveArtifact: ghi bytes vào layers/ (để xem tay), dedupe theo SHA256.
func (p *Peeler) saveArtifact(kind, note string, data []byte, depth int) {
	sum := p.shaHex(data)
	if p.Seen[sum] {
		return // đã ghi/đã xử lý
	}
	p.Seen[sum] = true
	if int64(len(data)) > p.MaxSize {
		data = data[:p.MaxSize]
		note += " (cắt theo -max-size)"
	}
	if p.Budget-int64(len(data)) < 0 {
		p.Res.AddNote("hết ngân sách trích xuất")
		return
	}
	p.Budget -= int64(len(data))
	p.Counter++
	name := fmt.Sprintf("layer%d-%s-%d%s", depth, kind, p.Counter, guessExt(data))
	dst := filepath.Join(p.Out, "layers", name)
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		p.Res.AddNote("ghi artifact lỗi: " + err.Error())
		return
	}
	p.Res.Layers = append(p.Res.Layers, Layer{Depth: depth, Kind: kind, Note: note,
		Path: name, Size: int64(len(data)), SHA: sum})
}

func (p *Peeler) shaHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// explodeZip: đọc zip từ RAM, trích entry an toàn (chống zip-slip).
func (p *Peeler) explodeZip(label string, data []byte, depth int) bool {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return false
	}
	p.log("↑ %s: zip với %d entry", label, len(zr.File))
	any := false
	for _, zf := range zr.File {
		if zf.UncompressedSize64 > uint64(p.MaxSize) {
			p.Res.AddNote(fmt.Sprintf("zip entry %s quá lớn (%dMB) — bỏ qua", zf.Name, zf.UncompressedSize64>>20))
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		content := readAllLimit(rc, p.MaxSize)
		rc.Close()
		if len(content) == 0 {
			continue
		}
		_ = filepath.Base(strings.ReplaceAll(zf.Name, "\\", "/")) // tên hiển thị trong note
		p.saveArtifact("zip-entry", label+" → "+zf.Name, content, depth)
		p.Process(label+" → "+zf.Name, content, depth)
		any = true
		if p.Budget <= 0 {
			break
		}
	}
	return any
}

// explodeTar: trích entry tar (raw hoặc đã gunzip).
func (p *Peeler) explodeTar(label string, data []byte, depth int) bool {
	tr := tar.NewReader(bytes.NewReader(data))
	any := false
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		if hdr.Size > p.MaxSize {
			continue
		}
		content := readAllLimit(tr, p.MaxSize)
		if len(content) == 0 {
			continue
		}
		p.saveArtifact("tar-entry", label+" → "+hdr.Name, content, depth)
		p.Process(label+" → "+hdr.Name, content, depth)
		any = true
		if p.Budget <= 0 {
			break
		}
	}
	return any
}

// ─── nhận dạng lớp ───

var (
	reSkip     = regexp.MustCompile(`(?m)^skip=(\d+)\s*$`)
	reTailPlus = regexp.MustCompile(`tail\s+(?:-n\s+)?\+(\d+)`)
)

// gzexeSkip: tìm byte offset bắt đầu payload gzip của stub kiểu gzexe.
func gzexeSkip(data []byte) (int, bool) {
	if !looksText(data) {
		return 0, false
	}
	text := string(data[:min(len(data), 16<<10)])
	skip := int64(-1)
	if m := reSkip.FindStringSubmatch(text); m != nil {
		skip = atoi64(m[1])
	} else if m := reTailPlus.FindStringSubmatch(text); m != nil {
		skip = atoi64(m[1])
	}
	if skip <= 1 {
		return 0, false
	}
	// byte offset của dòng thứ skip (1-based)
	off := 0
	lines := int64(1)
	for i := 0; i < len(data) && lines < skip; i++ {
		if data[i] == '\n' {
			lines++
		}
		off++
	}
	if lines != skip || off+3 > len(data) {
		return 0, false
	}
	if data[off] == 0x1f && data[off+1] == 0x8b && data[off+2] == 0x08 {
		return off, true
	}
	return 0, false
}

func markerOffset(text, marker string) (int, bool) {
	idx := strings.Index(text, "\n"+marker+"\n")
	if idx < 0 {
		return 0, false
	}
	return idx + 1 + len(marker) + 1, true
}

func looksLikePE(b []byte) bool {
	if len(b) < 0x40 {
		return false
	}
	peOff := int(uint32(b[0x3c]) | uint32(b[0x3d])<<8 | uint32(b[0x3e])<<16 | uint32(b[0x3f])<<24)
	if peOff <= 0 || peOff+4 > len(b) {
		return false
	}
	return b[peOff] == 'P' && b[peOff+1] == 'E' && b[peOff+2] == 0 && b[peOff+3] == 0
}

// validELF: parse header ELF nhanh — loại magic giả trong binary.
func validELF(b []byte) bool {
	if len(b) < 64 {
		return false
	}
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func guessFileType(data []byte) string {
	if looksText(data) {
		head := string(data[:min(len(data), 256)])
		switch {
		case strings.HasPrefix(head, "#!"):
			if i := strings.IndexByte(head, '\n'); i > 2 {
				return "script: " + strings.TrimSpace(head[2:i])
			}
			return "script"
		case strings.HasPrefix(head, "<?php"):
			return "PHP script"
		case strings.Contains(head, "<html") || strings.Contains(head, "<HTML"):
			return "HTML"
		case strings.HasPrefix(head, "# PowerShell") || strings.HasPrefix(head, "<#"):
			return "PowerShell script"
		}
		return "text"
	}
	if looksLikePE(data) {
		return "PE executable"
	}
	if bytes.HasPrefix(data, []byte{0x1f, 0x8b, 0x08}) {
		return "gzip"
	}
	return "binary"
}

func guessExt(data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}):
		return ".elf"
	case looksLikePE(data):
		return ".exe"
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b, 0x08}):
		return ".gz"
	case looksText(data):
		return ".txt"
	case len(data) > 262 && string(data[257:262]) == "ustar":
		return ".tar"
	default:
		return ".bin"
	}
}

func gunzipAll(data []byte, limit int64) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	return readAllLimit(gr, limit), nil
}

func readAllLimit(r io.Reader, limit int64) []byte {
	out, _ := io.ReadAll(io.LimitReader(r, limit))
	return out
}

func atoi64(s string) int64 {
	n := int64(0)
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return -1
		}
		n = n*10 + int64(s[i]-'0')
	}
	return n
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
