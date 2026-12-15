use fireemu_proto_firestore::google;
use prost::Message;
use std::io::{self, BufRead};

pub fn run() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (rpc, hex) = line.split_once(' ').unwrap();
        let bytes = super::from_hex_bytes(hex);
        let result = match rpc {
            "/google.firestore.v1.Firestore/GetDocument" => {
                google::firestore::v1::GetDocumentRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/ListDocuments" => {
                google::firestore::v1::ListDocumentsRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/UpdateDocument" => {
                google::firestore::v1::UpdateDocumentRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/DeleteDocument" => {
                google::firestore::v1::DeleteDocumentRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/BatchGetDocuments" => {
                google::firestore::v1::BatchGetDocumentsRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/BeginTransaction" => {
                google::firestore::v1::BeginTransactionRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/Commit" => {
                google::firestore::v1::CommitRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/Rollback" => {
                google::firestore::v1::RollbackRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/RunQuery" => {
                google::firestore::v1::RunQueryRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/ExecutePipeline" => {
                google::firestore::v1::ExecutePipelineRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/RunAggregationQuery" => {
                google::firestore::v1::RunAggregationQueryRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.v1.Firestore/PartitionQuery" => {
                google::firestore::v1::PartitionQueryRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/Write" => {
                google::firestore::v1::WriteRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/Listen" => {
                google::firestore::v1::ListenRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/ListCollectionIds" => {
                google::firestore::v1::ListCollectionIdsRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/BatchWrite" => {
                google::firestore::v1::BatchWriteRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.v1.Firestore/CreateDocument" => {
                google::firestore::v1::CreateDocumentRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.longrunning.Operations/ListOperations" => {
                google::longrunning::ListOperationsRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.longrunning.Operations/GetOperation" => {
                google::longrunning::GetOperationRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.longrunning.Operations/DeleteOperation" => {
                google::longrunning::DeleteOperationRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.longrunning.Operations/CancelOperation" => {
                google::longrunning::CancelOperationRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/CreateIndex" => {
                google::firestore::admin::v1::CreateIndexRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/ListIndexes" => {
                google::firestore::admin::v1::ListIndexesRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/GetIndex" => {
                google::firestore::admin::v1::GetIndexRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/DeleteIndex" => {
                google::firestore::admin::v1::DeleteIndexRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/GetField" => {
                google::firestore::admin::v1::GetFieldRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/UpdateField" => {
                google::firestore::admin::v1::UpdateFieldRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/ListFields" => {
                google::firestore::admin::v1::ListFieldsRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/ExportDocuments" => {
                google::firestore::admin::v1::ExportDocumentsRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/ImportDocuments" => {
                google::firestore::admin::v1::ImportDocumentsRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/BulkDeleteDocuments" => {
                google::firestore::admin::v1::BulkDeleteDocumentsRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/CreateDatabase" => {
                google::firestore::admin::v1::CreateDatabaseRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/GetDatabase" => {
                google::firestore::admin::v1::GetDatabaseRequest::decode(bytes.as_slice()).map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/ListDatabases" => {
                google::firestore::admin::v1::ListDatabasesRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/UpdateDatabase" => {
                google::firestore::admin::v1::UpdateDatabaseRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/DeleteDatabase" => {
                google::firestore::admin::v1::DeleteDatabaseRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/CreateUserCreds" => {
                google::firestore::admin::v1::CreateUserCredsRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/GetUserCreds" => {
                google::firestore::admin::v1::GetUserCredsRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/ListUserCreds" => {
                google::firestore::admin::v1::ListUserCredsRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/EnableUserCreds" => {
                google::firestore::admin::v1::EnableUserCredsRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/DisableUserCreds" => {
                google::firestore::admin::v1::DisableUserCredsRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/ResetUserPassword" => {
                google::firestore::admin::v1::ResetUserPasswordRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            "/google.firestore.admin.v1.FirestoreAdmin/DeleteUserCreds" => {
                google::firestore::admin::v1::DeleteUserCredsRequest::decode(bytes.as_slice())
                    .map(drop)
            }
            _ => panic!("unknown RPC"),
        };
        match result {
            Ok(()) => println!("OK"),
            Err(error) => println!("{error:?}\t{error}"),
        }
    }
}
