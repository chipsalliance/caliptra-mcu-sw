// Licensed under the Apache-2.0 license

//! The arguments for the various operations which the firmware-bundler supports.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Subcommand};

use crate::{manifest::Manifest, utils};

/// Arguments common among all subcommands.
#[derive(Args, Default, Debug, Clone)]
pub struct Common {
    /// The manifest file describing the platform to be deployed to, and which binaries to
    /// deploy to it.
    pub manifest: PathBuf,

    /// The location of the workspace Cargo.toml file for the set of applications being built.
    /// If not specified the tool will attempt to find the workspace directory by finding the
    /// directory highest in the stack with a `Cargo.toml` specified.
    #[arg(long)]
    pub workspace_dir: Option<PathBuf>,

    /// Specify an SVN for the McuImageHeader.  If this is populated the bundle will begin with an
    /// McuImageHeader with the given svn value, and the binaries moved appropriately.
    #[arg(long)]
    pub svn: Option<u16>,

    /// The target directory to use for this build.  If not specified the tool will attempt to find
    /// the target directory based on the workspace directory.
    #[arg(long)]
    pub target_dir: Option<PathBuf>,

    /// The cargo profile to build with (passed to `cargo rustc --profile <name>`).  Defaults to
    /// `release`; built artifacts land in `target/<tuple>/<profile>/`.
    #[arg(long, default_value = "release")]
    pub profile: String,
}

impl Common {
    /// Retrieve a validated Manifest instance based on the manifest path passed on the command
    /// line.
    pub fn manifest(&self) -> Result<Manifest> {
        let contents = std::fs::read_to_string(&self.manifest)?;
        let manifest: Manifest = toml::from_str(&contents)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Retrieve the target directory, either derived from the command line specification for the
    /// workspace directory, algorithmically based on the current execution directory, or
    /// explicitly overridden via the `target_dir` field.
    pub fn target_dir(&self) -> Result<PathBuf> {
        if let Some(td) = &self.target_dir {
            return Ok(td.clone());
        }
        match &self.workspace_dir {
            Some(wd) => Ok(wd.join("target")),
            None => utils::find_target_directory(),
        }
    }

    /// Retrieve the cargo profile name (defaults to `"release"` if unset / empty).
    pub fn profile(&self) -> &str {
        if self.profile.is_empty() {
            "release"
        } else {
            &self.profile
        }
    }

    /// Retrieve the build-output directory: `<target>/<tuple>/<profile>/`.
    /// Named `release_dir` for backwards compatibility — historically the bundler always built
    /// with `--release` and emitted into `target/<tuple>/release/`.
    pub fn release_dir(&self) -> Result<PathBuf> {
        let manifest = self.manifest()?;
        let profile = self.profile().to_string();
        self.target_dir()
            .map(|t| t.join(manifest.platform.tuple).join(profile))
    }

    /// Create a new Common struct for testing purposes.
    #[cfg(test)]
    pub fn new_for_test(workspace_dir: PathBuf) -> Self {
        Common {
            manifest: workspace_dir.join("manifest.toml"),
            workspace_dir: Some(workspace_dir),
            svn: None,
            target_dir: None,
            profile: "release".to_string(),
        }
    }
}

/// Arguments required for commands which execute the LD step of the build process.
#[derive(Args, Default, Debug, Clone)]
pub struct LdArgs {
    /// The base ROM linker layout.  This will be customized via individual applications ROM, and
    /// RAM memory usages.  If not specified a generally applicable default file will be utilized.
    #[arg(long)]
    pub rom_ld_base: Option<PathBuf>,

    /// The base kernel linker layout.  This will be customized via individaul ITCM and RAM memory
    /// usage.  If not specified the default tockOS kernel layout file will be used.
    #[arg(long)]
    pub kernel_ld_base: Option<PathBuf>,

    /// The base app linker layout.  This will be customized via individaul ITCM and RAM memory
    /// usage.  If not specified the default tockOS app layout file will be used.
    #[arg(long)]
    pub app_ld_base: Option<PathBuf>,

    /// The base bare metal linker layout. If not specified the default bare metal layout file will
    /// be used.
    #[arg(long)]
    pub bare_metal_ld_base: Option<PathBuf>,
}

/// Arguments required for commands which execute the build step of the bundle process.
#[derive(Args, Default, Debug, Clone)]
pub struct BuildArgs {
    /// Explicit binary output path for a single-target build.
    #[arg(skip)]
    pub binary_output: Option<PathBuf>,

    /// If specified the objcopy binary to use.  If not specified the bundler will attempt to use
    /// `llvm-objcopy` from the rustc compiler.
    #[arg(long, env = "OBJCOPY")]
    pub objcopy: Option<PathBuf>,

    /// If specified the features to enable for the rom binaries (kernel and apps) being compiled.
    /// Multiple features can be specified as follows: `feature_a,feature_b,etc...`.
    #[arg(long)]
    pub rom_features: Option<String>,

    /// A `--cfg` option to add to the rustflags of the ROM build, for example `rom_patch_demo`.
    /// Can be given more than once.
    #[arg(long)]
    pub rom_cfg: Vec<String>,

    /// Pin a ROM with Cargo features `noinline` for ROM patching, as the default ROM always is
    /// (see `rom_patching::pinned`).
    #[arg(long)]
    pub rom_patchable: bool,

    /// If specified the features to enable for the runtime binaries (kernel and apps) being
    /// compiled.  Multiple features can be specified as follows: `feature_a,feature_b,etc...`.
    #[arg(long)]
    pub runtime_features: Option<String>,

    /// If set, pass `--no-default-features` to cargo when building runtime binaries.
    #[arg(long)]
    pub no_default_features: bool,

    /// If set, don't build the ROM, even if the manifest specifies one.
    #[arg(long)]
    pub skip_rom: bool,

    /// Content fingerprint for generated user-app configuration.
    #[arg(skip)]
    pub user_app_config_fingerprint: Option<String>,

    /// Concise-evidence measurement budget for the user app. An explicit
    /// `CALIPTRA_CONCISE_EVIDENCE_MEASUREMENT_COUNT` in the environment takes precedence.
    #[arg(skip)]
    pub concise_evidence_measurement_count: Option<usize>,
}

/// Arguments required for commands which execute the bundle step of the bundle process.
#[derive(Args, Default, Debug, Clone)]
pub struct BundleArgs {
    /// The name to give the bundled runtime binary output by the bundle step.  A file with the
    /// given name will be placed in the `<workspace>/target/<target-tuple>/release` directory.
    #[arg(long)]
    pub bundle_name: Option<String>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Commands {
    /// Build the collection of binaries associated with a firmware bundle.  This will not bundle
    /// them, only build them.  These will be published to
    /// `<workspace>/target/<target-tuple>/release`.
    Build {
        #[command(flatten)]
        common: Common,

        #[command(flatten)]
        ld: LdArgs,

        #[command(flatten)]
        build: BuildArgs,

        /// If specified, build only the module specified by the given name.
        ///
        /// Note: If `dynamic_sizing` is enabled, other applications may be built during the sizing
        /// operation to determine the memory region available to the given application.
        target: Option<String>,
    },

    /// Build and bundle the collection of binaries required for a deployment.  The bundles will
    /// be published to `<workspace>/target/<target-tuple>/release`.
    Bundle {
        #[command(flatten)]
        common: Common,

        #[command(flatten)]
        ld: LdArgs,

        #[command(flatten)]
        build: BuildArgs,

        #[command(flatten)]
        bundle: BundleArgs,
    },
}
