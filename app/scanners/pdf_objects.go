package scanners

import (
	"bytes"
	"context"
	"time"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

// Bounds for pdfcpu object-graph analysis. Parsing is more expensive than the
// raw token scan, so it has a smaller size cap, a wall-clock timeout and tight
// parser resource limits.
const (
	pdfObjectByteLimit  = 16 << 20
	pdfObjectTimeout    = 5 * time.Second
	pdfObjectMaxNodes   = 200000
	pdfObjectMaxDepth   = 32
	pdfObjectMaxObjects = 100000
)

// pdfObjectNames parses data with pdfcpu and returns sensitive names found in
// the decoded object graph (including object streams). It never fails the
// scan: a parse error or timeout simply yields no object-level names, and the
// raw token prefilter still applies.
func pdfObjectNames(ctx context.Context, data []byte) (counts map[string]int) {
	if len(data) == 0 || len(data) > pdfObjectByteLimit || ctx.Err() != nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			counts = nil
		}
	}()

	// NewStatelessConfiguration avoids pdfcpu's default config-directory
	// access, so scanning never writes to disk.
	conf := model.NewStatelessConfiguration()
	conf.Limits.MaxInputBytes = int64(pdfObjectByteLimit)
	conf.Limits.MaxObjectBytes = 8 << 20
	conf.Limits.MaxStreamBytes = 8 << 20
	conf.Limits.MaxDecodeBytes = 16 << 20
	conf.Limits.MaxObjectCount = pdfObjectMaxObjects
	conf.Limits.MaxObjectStreamCount = 5000
	conf.Limits.MaxObjectStreamFirst = 4 << 20
	conf.Limits.MaxXRefEntries = pdfObjectMaxObjects
	conf.Limits.MaxRecursionDepth = pdfObjectMaxDepth

	parseCtx, cancel := context.WithTimeout(ctx, pdfObjectTimeout)
	defer cancel()
	pdfCtx, err := pdfcpu.Read(parseCtx, bytes.NewReader(data), conf)
	if err != nil || pdfCtx == nil || pdfCtx.XRefTable == nil {
		return nil
	}

	// Objects stored in object streams are loaded lazily, so indirect
	// references are resolved through the xref table.
	objects := make(map[int]types.Object, len(pdfCtx.XRefTable.Table))
	for nr, entry := range pdfCtx.XRefTable.Table {
		if entry != nil && entry.Object != nil {
			objects[nr] = entry.Object
		}
	}

	counts = make(map[string]int)
	nodes := 0
	visited := make(map[int]struct{}, len(objects))
	for nr, obj := range objects {
		if parseCtx.Err() != nil || nodes >= pdfObjectMaxNodes {
			break
		}
		if _, ok := visited[nr]; ok {
			continue
		}
		visited[nr] = struct{}{}
		pdfWalkObject(parseCtx, obj, counts, 0, &nodes, objects, visited)
	}
	return counts
}

// pdfWalkObject visits one object and its children, resolving indirect
// references at most once so crafted cycles cannot loop.
func pdfWalkObject(ctx context.Context, obj types.Object, counts map[string]int, depth int, nodes *int, objects map[int]types.Object, visited map[int]struct{}) {
	if obj == nil || depth > pdfObjectMaxDepth || *nodes >= pdfObjectMaxNodes {
		return
	}
	*nodes++
	switch o := obj.(type) {
	case types.Dict:
		for key, value := range o {
			pdfCountName(counts, key)
			pdfWalkObject(ctx, value, counts, depth+1, nodes, objects, visited)
		}
	case types.StreamDict:
		for key, value := range o.Dict {
			pdfCountName(counts, key)
			pdfWalkObject(ctx, value, counts, depth+1, nodes, objects, visited)
		}
		// Raw/Content are stream payloads; the dictionary is what carries
		// the active-content names, and decoding payloads is left to the
		// parser's own bounded decode.
	case types.Array:
		for _, value := range o {
			pdfWalkObject(ctx, value, counts, depth+1, nodes, objects, visited)
		}
	case types.Name:
		pdfCountName(counts, string(o))
	case types.IndirectRef:
		nr := int(o.ObjectNumber)
		if _, ok := visited[nr]; ok {
			return
		}
		visited[nr] = struct{}{}
		if target, ok := objects[nr]; ok {
			pdfWalkObject(ctx, target, counts, depth+1, nodes, objects, visited)
		}
	case types.LazyObjectStreamObject:
		// Objects inside object streams are decoded on demand.
		decoded, err := (&o).DecodedObject(ctx)
		if err == nil && decoded != nil {
			pdfWalkObject(ctx, decoded, counts, depth+1, nodes, objects, visited)
		}
	}
}

func pdfCountName(counts map[string]int, name string) {
	if counts == nil {
		return
	}
	token := pdfSensitiveName(name)
	if token == "" || counts[token] >= pdfMaxNameCounts {
		return
	}
	counts[token]++
}
