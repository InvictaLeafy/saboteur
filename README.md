# Grand Saboteur on Vercel

## 1. GitHub
1. At github.com, click **+ > New repository**, name it `grand-saboteur`, and create it.
2. Click **uploading an existing file**. Drag in `index.html`, `README.md` and the whole `api` folder, then **Commit changes**. The function must end up at `api/db.js`.

## 2. Vercel
1. At vercel.com, choose **Continue with GitHub**.
2. **Add New > Project**, import `grand-saboteur`, preset **Other**, then **Deploy**.

## 3. Storage
1. Open the project's **Storage** tab, add **Upstash for Redis** from the Marketplace, pick the free plan, and connect it to this project.
2. Go to **Deployments**, open the menu on the latest one, and **Redeploy**.

## 4. Keeping accounts
- **Moderator:** sign up on your site first. Then in **Settings > Environment Variables**, add `ADMIN_USERNAME` with your exact username and redeploy. You can then delete anyone's messages.
- **See accounts:** open the Redis database from the Storage tab, then its data browser. Accounts are in `gs:users` (passwords are hashed).
- **Delete an account:** remove that username's field from `gs:users`. Its posts stay, and an existing login lasts up to 30 days.
- **Guests:** saved in the browser for 30 days. Logging out or clearing browser data loses the guest.
- **Forgotten passwords:** there is no reset yet.
- **Never** put the Redis token in GitHub. Vercel adds it for you.

## Limits
New messages show within about 5 seconds. The chat keeps the newest 300 messages. Free plans have monthly caps, so check usage in the dashboard.
