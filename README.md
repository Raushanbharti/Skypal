# Skypal: deployment
1. MongoDB Atlas: create a free cluster and database user, allow network access (0.0.0.0/0 for Render), copy the connection string.
2. Razorpay: Dashboard > Test Mode > API Keys. Copy Key ID and Secret.
3. Push this folder to a private GitHub repository.
4. Render: New > Web Service. Root Directory `backend`, Build `npm install`, Start `npm start`. Add every variable from `.env.example`.
5. Put your Render URL in `frontend/config.js` and push.
6. Vercel: Add New > Project. Root Directory `frontend`, preset "Other", no build command.
7. Set FRONTEND_URL on Render to your exact Vercel URL and redeploy.
8. Razorpay > Webhooks: URL `https://YOUR-BACKEND.onrender.com/api/webhook`, event `payment.captured`, same secret as RAZORPAY_WEBHOOK_SECRET. Enable automatic payment capture.
Admin panel: `https://your-site.vercel.app/admin.html`

Before going live: complete Razorpay KYC and switch to live keys; add privacy, refund, shipping, terms and contact pages. Refunds are done manually in the Razorpay dashboard.
