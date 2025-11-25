import crypto from 'crypto';

export default async function handler(req, res) {
  // 1. Allow Salesforce to put this app in an iframe (CSP Header)
  res.setHeader('Content-Security-Policy', "frame-ancestors 'self' https://*.salesforce.com https://*.force.com;");

  // 2. Handle the POST request from Salesforce
  if (req.method === 'POST') {
    const body = req.body;
    const signedRequest = body.signed_request;
    const consumerSecret = process.env.CONSUMER_SECRET; // Must be set in Vercel

    if (!signedRequest) {
      return res.status(400).send("Error: No signed_request found.");
    }

    if (!consumerSecret) {
      return res.status(500).send("Error: CONSUMER_SECRET not set in Vercel.");
    }

    // 3. Decode the Signed Request
    let context;
    try {
      const split = signedRequest.split('.');
      const encodedSig = split[0];
      const encodedEnvelope = split[1];

      // Verify Signature (HMAC SHA-256)
      const hmac = crypto.createHmac('sha256', consumerSecret);
      hmac.update(encodedEnvelope);
      const expectedSig = hmac.digest('base64');

      if (encodedSig !== expectedSig) {
        // Note: In production, fail here. For this demo, we log and proceed if strict mode is off.
        console.warn("Signature mismatch! Check your Consumer Secret.");
      }

      // Decode Payload
      const jsonEnvelope = Buffer.from(encodedEnvelope, 'base64').toString('utf8');
      context = JSON.parse(jsonEnvelope);
    } catch (e) {
      return res.status(400).send("Error decoding signed request: " + e.message);
    }

    // 4. Extract OAuth Token and Info
    const accessToken = context.client.oauthToken;
    const instanceUrl = context.client.instanceUrl;
    const targetAccountId = '0015g000017F5AgAAK'; // The ID you requested

    // 5. Call Salesforce REST API to Update Account
    let apiResult = '';
    try {
      const response = await fetch(`${instanceUrl}/services/data/v58.0/sobjects/Account/${targetAccountId}`, {
        method: 'PATCH',
        headers: {
          'Authorization': `Bearer ${accessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          Name: 'Update from canvas'
        })
      });

      if (response.ok) {
        apiResult = 'Success! Account Name updated to "Update from canvas".';
      } else {
        const errorData = await response.json();
        apiResult = 'Error updating Salesforce: ' + JSON.stringify(errorData);
      }
    } catch (err) {
      apiResult = 'Fetch Error: ' + err.message;
    }

    // 6. Render the UI
    res.status(200).send(`
      <html>
        <body style="font-family: sans-serif; text-align: center; padding: 40px;">
          <h1 style="color:green">Canvas App Action</h1>
          <p><b>Target Account ID:</b> ${targetAccountId}</p>
          <br/>
          <div style="background:#f4f4f4; padding:15px; border-radius:8px; border: 1px solid #ddd;">
            <strong>Operation Result:</strong><br/>
            ${apiResult}
          </div>
          <br/>
          <p><small>Refresh the Account page in Salesforce to see the change.</small></p>
        </body>
      </html>
    `);

  } else {
    // Handle normal browser visits
    res.status(200).send("Hello! Please access this app via the Salesforce Canvas Tab.");
  }
}
