// Command grpc-interop drives a Firestore gRPC endpoint with grpc-go and the published Firestore stubs
// (cloud.google.com/go/firestore/apiv1/firestorepb), an implementation independent of the server's own gRPC and
// HTTP/2 code. It runs a fixed list of scenarios (unary, server streaming, bidirectional streaming, messages larger
// than a frame and than the flow-control window, more calls than the advertised concurrent stream limit, a
// compressed request, a deadline, an unknown method) and prints one JSON object per line: the scenario, the
// status code the client saw, the code the scenario expects, and a summary of the responses that is free of
// timestamps and ids, so two servers can be compared.
//
// usage: grpc-interop HOST:PORT PROJECT
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/firestore/apiv1/firestorepb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/emptypb"
)

type result struct {
	Name    string `json:"name"`
	Code    string `json:"code"`
	Want    string `json:"want"`
	Summary any    `json:"summary,omitempty"`
	Message string `json:"message,omitempty"`
}

var (
	db   string
	docs string
)

// canonical renders a message as JSON with sorted keys, so equal messages give equal text.
func canonical(fields map[string]*firestorepb.Value) any {
	doc := &firestorepb.Document{Fields: fields}
	raw, err := protojson.Marshal(doc)
	if err != nil {
		return "marshal error: " + err.Error()
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "unmarshal error: " + err.Error()
	}
	return v
}

func str(s string) *firestorepb.Value {
	return &firestorepb.Value{ValueType: &firestorepb.Value_StringValue{StringValue: s}}
}

func integer(n int64) *firestorepb.Value {
	return &firestorepb.Value{ValueType: &firestorepb.Value_IntegerValue{IntegerValue: n}}
}

func update(name string, fields map[string]*firestorepb.Value) *firestorepb.Write {
	return &firestorepb.Write{Operation: &firestorepb.Write_Update{Update: &firestorepb.Document{Name: docs + "/" + name, Fields: fields}}}
}

func short(name string) string { return strings.TrimPrefix(name, docs+"/") }

func codeOf(err error) (string, string) {
	if err == nil {
		return codes.OK.String(), ""
	}
	s, _ := status.FromError(err)
	return s.Code().String(), s.Message()
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: grpc-interop HOST:PORT PROJECT")
		os.Exit(2)
	}
	db = "projects/" + os.Args[2] + "/databases/(default)"
	docs = db + "/documents"
	conn, err := grpc.NewClient("passthrough:///"+os.Args[1], grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16<<20)))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer conn.Close()
	client := firestorepb.NewFirestoreClient(conn)
	base := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer owner",
		"x-goog-request-params", "project_id="+os.Args[2]+"&database_id=(default)")
	out := json.NewEncoder(os.Stdout)
	emit := func(r result) {
		if err := out.Encode(r); err != nil {
			os.Exit(1)
		}
	}
	for _, sc := range scenarios {
		ctx, cancel := context.WithTimeout(base, 20*time.Second)
		r := sc.run(ctx, client, conn)
		cancel()
		r.Name, r.Want = sc.name, sc.want.String()
		emit(r)
	}
}

type scenario struct {
	name string
	want codes.Code
	run  func(context.Context, firestorepb.FirestoreClient, *grpc.ClientConn) result
}

const bigLen = 900_000 // larger than a frame (16 KiB) and the default flow-control window (64 KiB)

var scenarios = []scenario{
	{"commit-create", codes.OK, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		resp, err := c.Commit(ctx, &firestorepb.CommitRequest{Database: db, Writes: []*firestorepb.Write{
			update("interop/a", map[string]*firestorepb.Value{"n": integer(1), "s": str("one")}),
			update("interop/b", map[string]*firestorepb.Value{"n": integer(2), "s": str("two")}),
		}})
		code, msg := codeOf(err)
		var sum any
		if err == nil {
			sum = map[string]any{"writeResults": len(resp.GetWriteResults()), "hasCommitTime": resp.GetCommitTime() != nil}
		}
		return result{Code: code, Message: msg, Summary: sum}
	}},
	{"get-document", codes.OK, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		d, err := c.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: docs + "/interop/a"})
		code, msg := codeOf(err)
		var sum any
		if err == nil {
			sum = map[string]any{"name": short(d.GetName()), "fields": canonical(d.GetFields())}
		}
		return result{Code: code, Message: msg, Summary: sum}
	}},
	{"get-document-with-deadline-header", codes.OK, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second) // sent as grpc-timeout
		defer cancel()
		d, err := c.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: docs + "/interop/b"})
		code, msg := codeOf(err)
		var sum any
		if err == nil {
			sum = short(d.GetName())
		}
		return result{Code: code, Message: msg, Summary: sum}
	}},
	{"get-missing-document", codes.NotFound, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		_, err := c.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: docs + "/interop/missing"})
		code, msg := codeOf(err)
		return result{Code: code, Message: msg}
	}},
	{"get-malformed-name", codes.InvalidArgument, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		_, err := c.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: "not-a-document-name"})
		code, msg := codeOf(err)
		return result{Code: code, Message: msg}
	}},
	{"batch-get-server-streaming", codes.OK, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		stream, err := c.BatchGetDocuments(ctx, &firestorepb.BatchGetDocumentsRequest{Database: db,
			Documents: []string{docs + "/interop/a", docs + "/interop/missing", docs + "/interop/b"}})
		var got []string
		for err == nil {
			var r *firestorepb.BatchGetDocumentsResponse
			r, err = stream.Recv()
			if err == nil {
				if f := r.GetFound(); f != nil {
					got = append(got, "found:"+short(f.GetName()))
				} else {
					got = append(got, "missing:"+short(r.GetMissing()))
				}
			}
		}
		if errors.Is(err, io.EOF) {
			err = nil
		}
		sort.Strings(got)
		code, msg := codeOf(err)
		return result{Code: code, Message: msg, Summary: got}
	}},
	{"run-query-server-streaming", codes.OK, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		stream, err := c.RunQuery(ctx, &firestorepb.RunQueryRequest{Parent: docs,
			QueryType: &firestorepb.RunQueryRequest_StructuredQuery{StructuredQuery: &firestorepb.StructuredQuery{
				From:    []*firestorepb.StructuredQuery_CollectionSelector{{CollectionId: "interop"}},
				OrderBy: []*firestorepb.StructuredQuery_Order{{Field: &firestorepb.StructuredQuery_FieldReference{FieldPath: "n"}, Direction: firestorepb.StructuredQuery_DESCENDING}},
			}}})
		var got []string
		for err == nil {
			var r *firestorepb.RunQueryResponse
			r, err = stream.Recv()
			if err == nil && r.GetDocument() != nil {
				got = append(got, short(r.GetDocument().GetName()))
			}
		}
		if errors.Is(err, io.EOF) {
			err = nil
		}
		code, msg := codeOf(err)
		return result{Code: code, Message: msg, Summary: got}
	}},
	{"list-documents", codes.OK, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		resp, err := c.ListDocuments(ctx, &firestorepb.ListDocumentsRequest{Parent: docs, CollectionId: "interop"})
		code, msg := codeOf(err)
		var got []string
		for _, d := range resp.GetDocuments() {
			got = append(got, short(d.GetName()))
		}
		return result{Code: code, Message: msg, Summary: got}
	}},
	{"large-message-both-ways", codes.OK, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		big := strings.Repeat("x", bigLen-1) + "!"
		_, err := c.Commit(ctx, &firestorepb.CommitRequest{Database: db, Writes: []*firestorepb.Write{
			update("interop/big", map[string]*firestorepb.Value{"s": str(big)})}})
		if err != nil {
			code, msg := codeOf(err)
			return result{Code: code, Message: "commit: " + msg}
		}
		d, err := c.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: docs + "/interop/big"})
		code, msg := codeOf(err)
		var sum any
		if err == nil {
			s := d.GetFields()["s"].GetStringValue()
			sum = map[string]any{"len": len(s), "intact": s == big}
		}
		return result{Code: code, Message: msg, Summary: sum}
	}},
	{"concurrent-calls-over-stream-limit", codes.OK, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		const n = 40
		var wg sync.WaitGroup
		codesSeen := make([]string, n)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				_, err := c.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: docs + "/interop/a"})
				codesSeen[i], _ = codeOf(err)
			}(i)
		}
		wg.Wait()
		counts := map[string]int{}
		for _, s := range codesSeen {
			counts[s]++
		}
		code := codes.OK.String()
		if counts[code] != n {
			code = "MIXED"
		}
		return result{Code: code, Summary: counts}
	}},
	{"write-stream-bidi", codes.OK, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		stream, err := c.Write(ctx)
		steps := []string{}
		fail := func(stage string, err error) result {
			code, msg := codeOf(err)
			return result{Code: code, Message: stage + ": " + msg, Summary: steps}
		}
		if err != nil {
			return fail("open", err)
		}
		if err := stream.Send(&firestorepb.WriteRequest{Database: db}); err != nil {
			return fail("handshake send", err)
		}
		hs, err := stream.Recv()
		if err != nil {
			return fail("handshake recv", err)
		}
		steps = append(steps, fmt.Sprintf("handshake token=%t results=%d", len(hs.GetStreamToken()) > 0, len(hs.GetWriteResults())))
		if err := stream.Send(&firestorepb.WriteRequest{StreamToken: hs.GetStreamToken(), Writes: []*firestorepb.Write{
			update("interop/w", map[string]*firestorepb.Value{"n": integer(3)})}}); err != nil {
			return fail("write send", err)
		}
		wr, err := stream.Recv()
		if err != nil {
			return fail("write recv", err)
		}
		steps = append(steps, fmt.Sprintf("write token=%t results=%d", len(wr.GetStreamToken()) > 0, len(wr.GetWriteResults())))
		if err := stream.CloseSend(); err != nil {
			return fail("close", err)
		}
		_, err = stream.Recv()
		if errors.Is(err, io.EOF) {
			steps = append(steps, "eof")
			err = nil
		}
		code, msg := codeOf(err)
		return result{Code: code, Message: msg, Summary: steps}
	}},
	{"listen-bidi", codes.OK, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stream, err := c.Listen(ctx)
		if err != nil {
			code, msg := codeOf(err)
			return result{Code: code, Message: msg}
		}
		err = stream.Send(&firestorepb.ListenRequest{Database: db, TargetChange: &firestorepb.ListenRequest_AddTarget{AddTarget: &firestorepb.Target{
			TargetId: 7,
			TargetType: &firestorepb.Target_Query{Query: &firestorepb.Target_QueryTarget{Parent: docs,
				QueryType: &firestorepb.Target_QueryTarget_StructuredQuery{StructuredQuery: &firestorepb.StructuredQuery{
					From: []*firestorepb.StructuredQuery_CollectionSelector{{CollectionId: "interop"}},
					Where: &firestorepb.StructuredQuery_Filter{FilterType: &firestorepb.StructuredQuery_Filter_FieldFilter{FieldFilter: &firestorepb.StructuredQuery_FieldFilter{
						Field: &firestorepb.StructuredQuery_FieldReference{FieldPath: "n"}, Op: firestorepb.StructuredQuery_FieldFilter_LESS_THAN_OR_EQUAL, Value: integer(2)}}},
				}}}},
		}}})
		var events []string
		for err == nil {
			var r *firestorepb.ListenResponse
			r, err = stream.Recv()
			if err != nil {
				break
			}
			switch {
			case r.GetTargetChange() != nil:
				tc := r.GetTargetChange()
				events = append(events, fmt.Sprintf("target %s %v", tc.GetTargetChangeType(), tc.GetTargetIds()))
				if tc.GetTargetChangeType() == firestorepb.TargetChange_CURRENT {
					cancel()
					err = io.EOF
				}
			case r.GetDocumentChange() != nil:
				events = append(events, "document "+short(r.GetDocumentChange().GetDocument().GetName()))
			default:
				events = append(events, "other")
			}
		}
		if errors.Is(err, io.EOF) {
			err = nil
		}
		code, msg := codeOf(err)
		return result{Code: code, Message: msg, Summary: events}
	}},
	{"compressed-request", codes.Unimplemented, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		_, err := c.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: docs + "/interop/a"}, grpc.UseCompressor(gzip.Name))
		code, msg := codeOf(err)
		return result{Code: code, Message: msg}
	}},
	{"unknown-method", codes.Unimplemented, func(ctx context.Context, _ firestorepb.FirestoreClient, conn *grpc.ClientConn) result {
		err := conn.Invoke(ctx, "/google.firestore.v1.Firestore/NoSuchMethod", &emptypb.Empty{}, &emptypb.Empty{})
		code, msg := codeOf(err)
		return result{Code: code, Message: msg}
	}},
	{"delete-and-confirm", codes.NotFound, func(ctx context.Context, c firestorepb.FirestoreClient, _ *grpc.ClientConn) result {
		if _, err := c.DeleteDocument(ctx, &firestorepb.DeleteDocumentRequest{Name: docs + "/interop/big"}); err != nil {
			code, msg := codeOf(err)
			return result{Code: code, Message: "delete: " + msg}
		}
		_, err := c.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: docs + "/interop/big"})
		code, msg := codeOf(err)
		return result{Code: code, Message: msg}
	}},
}
