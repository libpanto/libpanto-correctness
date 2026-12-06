package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
)

type oracleNode struct {
	Kind           string              `json:"kind"`
	ContentType    string              `json:"content_type"`
	DecodedSHA256  string              `json:"decoded_sha256"`
	DecodeErr      bool                `json:"-"`
	Defects        []string            `json:"defects"`
	OrderedHeaders [][2]string         `json:"headers"`
	HeaderMap      map[string][]string `json:"-"`
	Children       []oracleNode        `json:"children"`
}

func runGoOracle(raw []byte, recursive bool) (oracleNode, error) {
	return parseGoEntity(raw, recursive, 0)
}

func parseGoEntity(raw []byte, recursive bool, depth int) (oracleNode, error) {
	if depth > 64 {
		return oracleNode{}, io.ErrShortBuffer
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return oracleNode{}, err
	}
	body, err := io.ReadAll(msg.Body)
	if err != nil {
		return oracleNode{}, err
	}
	return buildGoNode(textproto.MIMEHeader(msg.Header), body, recursive, depth)
}

func extractGoHeaders(hdr textproto.MIMEHeader) map[string][]string {
	m := make(map[string][]string, len(hdr))
	for k, vals := range hdr {
		lk := strings.ToLower(k)
		m[lk] = append(m[lk], vals...)
	}
	return m
}

func buildGoNode(hdr textproto.MIMEHeader, body []byte, recursive bool, depth int) (oracleNode, error) {
	ct := hdr.Get("Content-Type")
	cte := strings.ToLower(strings.TrimSpace(hdr.Get("Content-Transfer-Encoding")))
	hmap := extractGoHeaders(hdr)

	if ct != "" {
		mediaType, params, err := mime.ParseMediaType(ct)
		if err == nil {
			if strings.HasPrefix(mediaType, "multipart/") {
				if boundary := params["boundary"]; boundary != "" {
					mr := multipart.NewReader(bytes.NewReader(body), boundary)
					var children []oracleNode
					for {
						part, err := mr.NextRawPart()
						if err == io.EOF {
							break
						}
						if err != nil {
							return oracleNode{}, err
						}
						pbody, err := io.ReadAll(part)
						if err != nil {
							return oracleNode{}, err
						}
						child, err := buildGoNode(part.Header, pbody, recursive, depth+1)
						if err != nil {
							return oracleNode{}, err
						}
						children = append(children, child)
					}
					return oracleNode{
						Kind:        "multipart",
						ContentType: ct,
						HeaderMap:   hmap,
						Children:    children,
					}, nil
				}
			} else if recursive && (mediaType == "message/rfc822" || (mediaType == "message/global" && cte != "base64" && cte != "quoted-printable")) {
				child, err := parseGoEntity(body, recursive, depth+1)
				if err != nil {
					return oracleNode{}, err
				}
				return oracleNode{
					Kind:        "message",
					ContentType: ct,
					HeaderMap:   hmap,
					Children:    []oracleNode{child},
				}, nil
			}
		}
	}

	decoded, decErr := decodeGoCTE(body, cte)
	node := oracleNode{
		Kind:        "leaf",
		ContentType: ct,
		HeaderMap:   hmap,
		DecodeErr:   decErr != nil,
	}
	if decErr == nil {
		sum := sha256.Sum256(decoded)
		node.DecodedSHA256 = hex.EncodeToString(sum[:])
	}
	return node, nil
}

func decodeGoCTE(body []byte, cte string) ([]byte, error) {
	switch cte {
	case "", "7bit", "8bit", "binary":
		return body, nil
	case "base64":
		var clean bytes.Buffer
		clean.Grow(len(body))
		for _, b := range body {
			if b == '\r' || b == '\n' || b == ' ' || b == '\t' {
				continue
			}
			clean.WriteByte(b)
		}
		return base64.StdEncoding.DecodeString(clean.String())
	case "quoted-printable":
		return io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
	default:
		return body, nil
	}
}
