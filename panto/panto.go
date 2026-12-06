package panto

/*
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "panto.h"

typedef struct {
    uint64_t allocs;
    uint64_t frees;
    panto_allocator_t alloc;
} panto_count_ctx_t;

static void *count_alloc(void *ctx, size_t size) {
    panto_count_ctx_t *c = (panto_count_ctx_t *)ctx;
    void *p = malloc(size == 0 ? 1 : size);
    if (p != NULL) {
        c->allocs++;
    }
    return p;
}

static void count_free(void *ctx, void *ptr) {
    if (ptr == NULL) {
        return;
    }
    panto_count_ctx_t *c = (panto_count_ctx_t *)ctx;
    c->frees++;
    free(ptr);
}

static panto_count_ctx_t *new_counting_ctx(void) {
    panto_count_ctx_t *c = (panto_count_ctx_t *)calloc(1, sizeof(panto_count_ctx_t));
    if (c == NULL) {
        return NULL;
    }
    c->alloc.struct_size = (uint32_t)sizeof(panto_allocator_t);
    c->alloc.ctx = c;
    c->alloc.alloc = count_alloc;
    c->alloc.realloc = NULL;
    c->alloc.free = count_free;
    return c;
}

static bool collect_diag_cb(void *ctx, const panto_diagnostic_t *diag) {
    uint64_t *err_and_warn = (uint64_t *)ctx;
    if (diag->severity == PANTO_DIAG_ERROR) {
        err_and_warn[0]++;
    } else if (diag->severity == PANTO_DIAG_WARNING) {
        err_and_warn[1]++;
    }
    return true;
}

static panto_status_t validate_with_counts(
    const panto_doc_t *doc,
    uint64_t *out_errors,
    uint64_t *out_warnings,
    panto_error_t *err
) {
    uint64_t counts[2] = {0, 0};
    panto_status_t st = panto_doc_validate(doc, collect_diag_cb, counts, err);
    *out_errors = counts[0];
    *out_warnings = counts[1];
    return st;
}

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} panto_buf_t;

static panto_status_t buf_write_cb(void *ctx, const uint8_t *data, size_t len) {
    if (len == 0) {
        return PANTO_OK;
    }
    panto_buf_t *b = (panto_buf_t *)ctx;
    if (b->len + len > b->cap) {
        size_t new_cap = b->cap == 0 ? 4096 : b->cap * 2;
        while (new_cap < b->len + len) {
            new_cap *= 2;
        }
        uint8_t *p = (uint8_t *)realloc(b->data, new_cap);
        if (p == NULL) {
            return PANTO_ERR_OOM;
        }
        b->data = p;
        b->cap = new_cap;
    }
    memcpy(b->data + b->len, data, len);
    b->len += len;
    return PANTO_OK;
}

static panto_status_t write_part_to_buf(
    const panto_part_t *part,
    panto_buf_t *out,
    panto_error_t *err
) {
    out->data = NULL;
    out->len = 0;
    out->cap = 0;
    panto_writer_t w;
    w.struct_size = (uint32_t)sizeof(panto_writer_t);
    w.ctx = out;
    w.write = buf_write_cb;
    panto_status_t st = panto_part_write(part, NULL, w, err);
    if (st != PANTO_OK) {
        free(out->data);
        out->data = NULL;
        out->len = 0;
        out->cap = 0;
    }
    return st;
}
*/
import "C"

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unsafe"
)

const StatusOK uint32 = C.PANTO_OK

type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type PartNode struct {
	Kind          string     `json:"kind"`
	ContentType   string     `json:"content_type,omitempty"`
	CTE           string     `json:"cte,omitempty"`
	DecodedSHA256 string     `json:"decoded_sha256,omitempty"`
	DecodeStatus  uint32     `json:"decode_status,omitempty"`
	Headers       []Header   `json:"headers,omitempty"`
	Children      []PartNode `json:"children,omitempty"`
}

type Doc struct {
	raw *C.panto_doc_t
	ctx *C.panto_count_ctx_t
}

func Version() string {
	return C.GoString(C.panto_version())
}

func StatusString(code uint32) string {
	return C.GoString(C.panto_status_string(C.panto_status_t(code)))
}

func Parse(input []byte, strict bool, recursiveMessage bool) (*Doc, uint32, string) {
	ctx := C.new_counting_ctx()

	var opts C.panto_parse_options_t
	C.panto_parse_options_init(&opts)
	opts.allocator = &ctx.alloc
	if strict {
		opts.mode = C.PANTO_PARSE_STRICT
	} else {
		opts.mode = C.PANTO_PARSE_LENIENT
	}
	if recursiveMessage {
		opts.flags |= C.PANTO_PARSE_FLAG_RECURSIVE_MESSAGE
	}

	var slice C.panto_slice_t
	if len(input) > 0 {
		slice.ptr = (*C.uint8_t)(unsafe.Pointer(&input[0]))
		slice.len = C.size_t(len(input))
	}

	var raw *C.panto_doc_t
	var perr C.panto_error_t
	C.panto_error_init(&perr)

	st := C.panto_parse_bytes(slice, &opts, &raw, &perr)
	if st != C.PANTO_OK {
		allocs := uint64(ctx.allocs)
		frees := uint64(ctx.frees)
		C.free(unsafe.Pointer(ctx))
		msg := C.GoString(&perr.message[0])
		if allocs != frees {
			msg = fmt.Sprintf("%s (LEAK on parse error: allocs=%d frees=%d)", msg, allocs, frees)
		}
		return nil, uint32(st), msg
	}

	return &Doc{
		raw: raw,
		ctx: ctx,
	}, StatusOK, ""
}

// Destroy frees the document and returns (allocs, frees) recorded by the counting allocator.
func (d *Doc) Destroy() (uint64, uint64) {
	if d == nil || d.raw == nil {
		return 0, 0
	}
	C.panto_doc_destroy(d.raw)
	d.raw = nil
	allocs := uint64(d.ctx.allocs)
	frees := uint64(d.ctx.frees)
	C.free(unsafe.Pointer(d.ctx))
	d.ctx = nil
	return allocs, frees
}

func (d *Doc) ParseDiagnosticCount() int {
	return int(C.panto_doc_parse_diagnostic_count(d.raw))
}

func (d *Doc) Validate() (status uint32, errCount uint64, warnCount uint64, msg string) {
	var perr C.panto_error_t
	C.panto_error_init(&perr)
	var ec, wc C.uint64_t
	st := C.validate_with_counts(d.raw, &ec, &wc, &perr)
	return uint32(st), uint64(ec), uint64(wc), C.GoString(&perr.message[0])
}

func (d *Doc) Write(canonicalize bool) ([]byte, uint32, string) {
	var opts C.panto_write_options_t
	C.panto_write_options_init(&opts)
	if canonicalize {
		opts.flags |= C.PANTO_WRITE_FLAG_CANONICALIZE
	}

	var out C.panto_bytes_t
	var perr C.panto_error_t
	C.panto_error_init(&perr)

	st := C.panto_doc_write_to_bytes(d.raw, &opts, &d.ctx.alloc, &out, &perr)
	if st != C.PANTO_OK {
		return nil, uint32(st), C.GoString(&perr.message[0])
	}
	defer C.panto_bytes_free(&d.ctx.alloc, out)

	if out.len == 0 || out.ptr == nil {
		return []byte{}, StatusOK, ""
	}
	return C.GoBytes(unsafe.Pointer(out.ptr), C.int(out.len)), StatusOK, ""
}

func (d *Doc) Snapshot() PartNode {
	root := C.panto_doc_root_const(d.raw)
	return d.snapshotPart(root)
}

func (d *Doc) RootChildCount() int {
	root := C.panto_doc_root_const(d.raw)
	return int(C.panto_part_child_count(root))
}

// WriteRootChild serializes root's child at idx using panto_part_write() in lossless mode.
func (d *Doc) WriteRootChild(idx int) ([]byte, uint32, string) {
	root := C.panto_doc_root_const(d.raw)
	child := C.panto_part_child_at_const(root, C.size_t(idx))
	if child == nil {
		return nil, C.PANTO_ERR_OUT_OF_RANGE, "child index out of range"
	}
	var buf C.panto_buf_t
	var perr C.panto_error_t
	C.panto_error_init(&perr)
	st := C.write_part_to_buf(child, &buf, &perr)
	if st != C.PANTO_OK {
		return nil, uint32(st), C.GoString(&perr.message[0])
	}
	defer C.free(unsafe.Pointer(buf.data))
	if buf.len == 0 || buf.data == nil {
		return []byte{}, StatusOK, ""
	}
	return C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len)), StatusOK, ""
}

// AddHeader appends a header to root (childIdx < 0) or root's child at childIdx.
func (d *Doc) AddHeader(childIdx int, name, value string) (uint32, string) {
	target := C.panto_doc_root(d.raw)
	if childIdx >= 0 {
		target = C.panto_part_child_at(target, C.size_t(childIdx))
		if target == nil {
			return C.PANTO_ERR_OUT_OF_RANGE, "child index out of range"
		}
	}
	nb := []byte(name)
	vb := []byte(value)
	var ns, vs C.panto_slice_t
	if len(nb) > 0 {
		ns.ptr = (*C.uint8_t)(unsafe.Pointer(&nb[0]))
		ns.len = C.size_t(len(nb))
	}
	if len(vb) > 0 {
		vs.ptr = (*C.uint8_t)(unsafe.Pointer(&vb[0]))
		vs.len = C.size_t(len(vb))
	}
	var perr C.panto_error_t
	C.panto_error_init(&perr)
	st := C.panto_part_header_add(target, ns, vs, &perr)
	return uint32(st), C.GoString(&perr.message[0])
}

// SetBodyDecodedAuto replaces a leaf part's body with decoded payload bytes using PANTO_CTE_AUTO.
func (d *Doc) SetBodyDecodedAuto(childIdx int, payload []byte) (uint32, string) {
	target := C.panto_doc_root(d.raw)
	if childIdx >= 0 {
		target = C.panto_part_child_at(target, C.size_t(childIdx))
		if target == nil {
			return C.PANTO_ERR_OUT_OF_RANGE, "child index out of range"
		}
	}
	var ps C.panto_slice_t
	if len(payload) > 0 {
		ps.ptr = (*C.uint8_t)(unsafe.Pointer(&payload[0]))
		ps.len = C.size_t(len(payload))
	}
	var perr C.panto_error_t
	C.panto_error_init(&perr)
	st := C.panto_part_set_body_decoded(target, ps, C.PANTO_CTE_AUTO, &perr)
	return uint32(st), C.GoString(&perr.message[0])
}

func (d *Doc) snapshotPart(p *C.panto_part_t) PartNode {
	node := PartNode{
		Kind: kindName(C.panto_part_kind(p)),
	}

	hcount := int(C.panto_part_header_count(p))
	for i := 0; i < hcount; i++ {
		var h C.panto_header_t
		h.struct_size = C.uint32_t(C.sizeof_panto_header_t)
		if C.panto_part_header_at(p, C.size_t(i), &h) != C.PANTO_OK {
			continue
		}
		name := sliceToString(h.name)
		val := sliceToString(h.value)
		node.Headers = append(node.Headers, Header{Name: name, Value: val})
		if node.ContentType == "" && strings.EqualFold(name, "Content-Type") {
			node.ContentType = val
		}
		if node.CTE == "" && strings.EqualFold(name, "Content-Transfer-Encoding") {
			node.CTE = val
		}
	}

	if C.panto_part_kind(p) == C.PANTO_PART_LEAF {
		var out C.panto_bytes_t
		var perr C.panto_error_t
		C.panto_error_init(&perr)
		st := C.panto_part_decode_body_to_bytes(p, &d.ctx.alloc, &out, &perr)
		node.DecodeStatus = uint32(st)
		if st == C.PANTO_OK {
			var body []byte
			if out.len > 0 && out.ptr != nil {
				body = C.GoBytes(unsafe.Pointer(out.ptr), C.int(out.len))
			}
			C.panto_bytes_free(&d.ctx.alloc, out)
			sum := sha256.Sum256(body)
			node.DecodedSHA256 = hex.EncodeToString(sum[:])
		}
	}

	ccount := int(C.panto_part_child_count(p))
	for i := 0; i < ccount; i++ {
		child := C.panto_part_child_at_const(p, C.size_t(i))
		if child != nil {
			node.Children = append(node.Children, d.snapshotPart(child))
		}
	}

	return node
}

func kindName(k C.panto_part_kind_t) string {
	switch k {
	case C.PANTO_PART_LEAF:
		return "leaf"
	case C.PANTO_PART_MULTIPART:
		return "multipart"
	case C.PANTO_PART_MESSAGE:
		return "message"
	default:
		return fmt.Sprintf("unknown(%d)", uint32(k))
	}
}

func sliceToString(s C.panto_slice_t) string {
	if s.len == 0 || s.ptr == nil {
		return ""
	}
	return C.GoStringN((*C.char)(unsafe.Pointer(s.ptr)), C.int(s.len))
}
