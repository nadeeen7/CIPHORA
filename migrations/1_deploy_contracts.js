const Forensic = artifacts.require("Forensic");

module.exports = function (deployer) {
  deployer.deploy(Forensic);
};
