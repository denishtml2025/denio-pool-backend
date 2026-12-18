const cyberRoutes = require("./cyber-routes");

const cyberApi = cyberRouter;

app.locals.cyber = {
  pool,
  axios,
  normalizePhone,
  validAdminToken,
  adminPhone: ADMIN_PHONE
};

const cyberRoutes = require("./cyber-routes");
app.use("/api/cyber", cyberRoutes);
