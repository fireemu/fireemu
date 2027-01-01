const { onDocumentCreated } = require('firebase-functions/v2/firestore');
const { initializeApp } = require('firebase-admin/app');
const { getFirestore } = require('firebase-admin/firestore');

initializeApp();

exports.issueReceipt = onDocumentCreated('orders/{orderId}', async event => {
  const receipt = getFirestore().collection('receipts').doc(event.params.orderId);
  try {
    await receipt.create({ issuedAt: Date.now(), total: event.data.get('total') });
  } catch (error) {
    // Only a prior successful create makes a replay safe to acknowledge.
    if (error.code !== 6) throw error; // gRPC ALREADY_EXISTS
  }
});
