"""
Subdomain takeover fingerprints — 40+ services.

Each fingerprint defines:
    service         — Human-readable service name
    cnames          — List of CNAME patterns (suffix match)
    response_codes  — HTTP status codes that indicate vulnerability
    body_strings    — Strings in HTTP body indicating unclaimed resource
    nxdomain        — Whether NXDOMAIN on the CNAME target is a takeover signal
    doc_url         — Reference documentation
"""

from __future__ import annotations
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Fingerprint:
    service: str
    cnames: list[str] = field(default_factory=list)
    response_codes: list[int] = field(default_factory=list)
    body_strings: list[str] = field(default_factory=list)
    nxdomain: bool = False
    doc_url: str = ""


FINGERPRINTS: list[Fingerprint] = [
    # --- Code / Hosting ---
    Fingerprint(
        service="GitHub Pages",
        cnames=["github.io", "githubusercontent.com"],
        response_codes=[404],
        body_strings=["There isn't a GitHub Pages site here.", "For root URLs (like http://example.com/)"],
        nxdomain=False,
        doc_url="https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site",
    ),
    Fingerprint(
        service="Heroku",
        cnames=["herokudns.com", "herokussl.com", "herokuapp.com", "herokunospace.com"],
        response_codes=[404],
        body_strings=["No such app", "no-such-app", "herokucdn.com/error-pages/no-such-app.html"],
        nxdomain=True,
        doc_url="https://devcenter.heroku.com/articles/custom-domains",
    ),
    Fingerprint(
        service="Bitbucket",
        cnames=["bitbucket.io"],
        response_codes=[404],
        body_strings=["Repository not found"],
        nxdomain=False,
        doc_url="https://support.atlassian.com/bitbucket-cloud/docs/publishing-a-website-on-bitbucket-cloud/",
    ),
    Fingerprint(
        service="GitLab Pages",
        cnames=["gitlab.io"],
        response_codes=[404],
        body_strings=["The page you're looking for could not be found"],
        nxdomain=False,
        doc_url="https://docs.gitlab.com/ee/user/project/pages/custom_domains_ssl_tls_certification/",
    ),
    Fingerprint(
        service="Surge.sh",
        cnames=["surge.sh"],
        response_codes=[404],
        body_strings=["project not found"],
        nxdomain=True,
        doc_url="https://surge.sh/help/adding-a-custom-domain",
    ),
    Fingerprint(
        service="Netlify",
        cnames=["netlify.app", "netlify.com"],
        response_codes=[404],
        body_strings=["Not Found - Request ID"],
        nxdomain=False,
        doc_url="https://docs.netlify.com/domains-https/custom-domains/",
    ),
    Fingerprint(
        service="Vercel",
        cnames=["vercel.app", "now.sh"],
        response_codes=[404],
        body_strings=["The deployment could not be found"],
        nxdomain=False,
        doc_url="https://vercel.com/docs/concepts/projects/domains",
    ),
    Fingerprint(
        service="Fly.io",
        cnames=["fly.dev"],
        response_codes=[404],
        body_strings=["this application has no running deployments"],
        nxdomain=True,
        doc_url="https://fly.io/docs/app-guides/custom-domains-with-fly/",
    ),
    Fingerprint(
        service="Render",
        cnames=["onrender.com"],
        response_codes=[404],
        body_strings=["render.com"],
        nxdomain=True,
        doc_url="https://render.com/docs/custom-domains",
    ),

    # --- AWS ---
    Fingerprint(
        service="AWS S3",
        cnames=["s3.amazonaws.com", "s3-website", "s3-us-", "s3-eu-", "s3-ap-", "s3.us-", "s3.eu-", "s3.ap-"],
        response_codes=[404, 403],
        body_strings=["NoSuchBucket", "The specified bucket does not exist", "BucketNotFound"],
        nxdomain=False,
        doc_url="https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html",
    ),
    Fingerprint(
        service="AWS CloudFront",
        cnames=["cloudfront.net"],
        response_codes=[403],
        body_strings=["Bad request", "ERROR: The request could not be satisfied"],
        nxdomain=False,
        doc_url="https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html",
    ),
    Fingerprint(
        service="AWS Elastic Beanstalk",
        cnames=["elasticbeanstalk.com"],
        response_codes=[404],
        body_strings=[],
        nxdomain=True,
        doc_url="https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/customdomains.html",
    ),
    Fingerprint(
        service="AWS Elastic Load Balancer",
        cnames=["elb.amazonaws.com"],
        response_codes=[],
        body_strings=[],
        nxdomain=True,
        doc_url="https://docs.aws.amazon.com/elasticloadbalancing/",
    ),

    # --- Azure ---
    Fingerprint(
        service="Azure Web Apps",
        cnames=["azurewebsites.net"],
        response_codes=[404],
        body_strings=["404 Web Site not found", "Microsoft Azure App Service"],
        nxdomain=True,
        doc_url="https://learn.microsoft.com/en-us/azure/app-service/app-service-web-tutorial-custom-domain",
    ),
    Fingerprint(
        service="Azure Cloud Apps",
        cnames=["cloudapp.net", "cloudapp.azure.com"],
        response_codes=[],
        body_strings=[],
        nxdomain=True,
        doc_url="https://learn.microsoft.com/en-us/azure/cloud-services/",
    ),
    Fingerprint(
        service="Azure Traffic Manager",
        cnames=["trafficmanager.net"],
        response_codes=[],
        body_strings=[],
        nxdomain=True,
        doc_url="https://learn.microsoft.com/en-us/azure/traffic-manager/",
    ),
    Fingerprint(
        service="Azure Blob Storage",
        cnames=["blob.core.windows.net"],
        response_codes=[404],
        body_strings=["BlobNotFound", "The specified container does not exist"],
        nxdomain=True,
        doc_url="https://learn.microsoft.com/en-us/azure/storage/blobs/",
    ),
    Fingerprint(
        service="Azure CDN",
        cnames=["azureedge.net"],
        response_codes=[404],
        body_strings=["<h1>404 Web Site not found.</h1>"],
        nxdomain=True,
        doc_url="https://learn.microsoft.com/en-us/azure/cdn/",
    ),
    Fingerprint(
        service="Azure Front Door",
        cnames=["azurefd.net"],
        response_codes=[400],
        body_strings=["Our services aren't available right now"],
        nxdomain=True,
        doc_url="https://learn.microsoft.com/en-us/azure/frontdoor/",
    ),

    # --- Google ---
    Fingerprint(
        service="Google Cloud Storage",
        cnames=["storage.googleapis.com", "c.storage.googleapis.com"],
        response_codes=[404],
        body_strings=["NoSuchBucket", "The specified bucket does not exist"],
        nxdomain=False,
        doc_url="https://cloud.google.com/storage/docs/hosting-static-website",
    ),
    Fingerprint(
        service="Firebase Hosting",
        cnames=["firebaseapp.com", "web.app"],
        response_codes=[404],
        body_strings=["Site Not Found"],
        nxdomain=False,
        doc_url="https://firebase.google.com/docs/hosting/custom-domain",
    ),

    # --- CMS / E-commerce ---
    Fingerprint(
        service="Shopify",
        cnames=["myshopify.com"],
        response_codes=[404],
        body_strings=["Sorry, this shop is currently unavailable", "Only one step left"],
        nxdomain=False,
        doc_url="https://help.shopify.com/en/manual/domains",
    ),
    Fingerprint(
        service="Tumblr",
        cnames=["domains.tumblr.com"],
        response_codes=[404],
        body_strings=["There's nothing here.", "Whatever you were looking for doesn't currently exist at this address"],
        nxdomain=False,
        doc_url="https://help.tumblr.com/hc/en-us/articles/231256548",
    ),
    Fingerprint(
        service="WordPress.com",
        cnames=["wordpress.com"],
        response_codes=[404],
        body_strings=["Do you want to register"],
        nxdomain=False,
        doc_url="https://wordpress.com/support/domains/",
    ),
    Fingerprint(
        service="Ghost",
        cnames=["ghost.io"],
        response_codes=[404],
        body_strings=["The thing you were looking for is no longer here", "Ghost(Pro)"],
        nxdomain=False,
        doc_url="https://ghost.org/docs/concepts/config/#custom-domains",
    ),
    Fingerprint(
        service="Squarespace",
        cnames=["squarespace.com", "ext-cust.squarespace.com"],
        response_codes=[404],
        body_strings=["No Such Account"],
        nxdomain=False,
        doc_url="https://support.squarespace.com/hc/en-us/articles/205812378",
    ),
    Fingerprint(
        service="Webflow",
        cnames=["proxy-ssl.webflow.com", "proxy.webflow.com"],
        response_codes=[404],
        body_strings=["The page you are looking for doesn't exist or has been moved"],
        nxdomain=False,
        doc_url="https://university.webflow.com/lesson/connect-a-custom-domain",
    ),

    # --- CDN / Edge ---
    Fingerprint(
        service="Fastly",
        cnames=["fastly.net", "fastlylb.net", "global.ssl.fastly.net"],
        response_codes=[500],
        body_strings=["Fastly error: unknown domain"],
        nxdomain=False,
        doc_url="https://docs.fastly.com/en/guides/adding-cname-records",
    ),
    Fingerprint(
        service="Pantheon",
        cnames=["pantheonsite.io"],
        response_codes=[404],
        body_strings=["The gods have no such site", "404 Site Not Found"],
        nxdomain=False,
        doc_url="https://pantheon.io/docs/domains",
    ),
    Fingerprint(
        service="Flywheel",
        cnames=["flywheelsites.com", "flywheelstaging.com"],
        response_codes=[404],
        body_strings=["We searched the land of"],
        nxdomain=True,
        doc_url="https://getflywheel.com/",
    ),

    # --- Support / SaaS ---
    Fingerprint(
        service="Zendesk",
        cnames=["zendesk.com"],
        response_codes=[404],
        body_strings=["Help Center Closed", "Oops, this help center no longer exists"],
        nxdomain=False,
        doc_url="https://support.zendesk.com/hc/en-us/articles/203664356",
    ),
    Fingerprint(
        service="Freshdesk",
        cnames=["freshdesk.com"],
        response_codes=[404],
        body_strings=["There is no helpdesk here!", "May be this is still freshly brewing"],
        nxdomain=False,
        doc_url="https://support.freshdesk.com/support/solutions/articles/37590",
    ),
    Fingerprint(
        service="HelpScout",
        cnames=["helpscoutdocs.com"],
        response_codes=[404],
        body_strings=["No settings were found for this company"],
        nxdomain=False,
        doc_url="https://docs.helpscout.com/",
    ),
    Fingerprint(
        service="HelpJuice",
        cnames=["helpjuice.com"],
        response_codes=[404],
        body_strings=["We could not find what you're looking for"],
        nxdomain=False,
        doc_url="https://help.helpjuice.com/",
    ),
    Fingerprint(
        service="Intercom",
        cnames=["custom.intercom.help"],
        response_codes=[404],
        body_strings=["This page is reserved for a", "Uh oh. That page doesn't exist"],
        nxdomain=False,
        doc_url="https://www.intercom.com/help/en/articles/3-set-up-your-custom-domain",
    ),

    # --- Status / Docs ---
    Fingerprint(
        service="Statuspage.io",
        cnames=["statuspage.io"],
        response_codes=[404],
        body_strings=["You are being <a href=", "Status page pushed a DNS"],
        nxdomain=True,
        doc_url="https://support.atlassian.com/statuspage/docs/point-your-custom-domain-at-statuspage/",
    ),
    Fingerprint(
        service="Readme.io",
        cnames=["readme.io"],
        response_codes=[404],
        body_strings=["Project doesnt exist"],
        nxdomain=False,
        doc_url="https://docs.readme.com/docs/setting-up-custom-domain",
    ),
    Fingerprint(
        service="ReadTheDocs",
        cnames=["readthedocs.io"],
        response_codes=[404],
        body_strings=["unknown to Read the Docs"],
        nxdomain=False,
        doc_url="https://docs.readthedocs.io/en/stable/custom_domains.html",
    ),

    # --- Marketing / Landing ---
    Fingerprint(
        service="Unbounce",
        cnames=["unbouncepages.com"],
        response_codes=[404],
        body_strings=["The requested URL was not found on this server", "The page you were looking for"],
        nxdomain=True,
        doc_url="https://documentation.unbounce.com/hc/en-us/articles/203661044",
    ),
    Fingerprint(
        service="LaunchRock",
        cnames=["launchrock.com"],
        response_codes=[404],
        body_strings=["It looks like you may have taken a wrong turn"],
        nxdomain=False,
        doc_url="https://help.launchrock.com/",
    ),
    Fingerprint(
        service="Instapage",
        cnames=["pageserve.co", "secure.pageserve.co"],
        response_codes=[404],
        body_strings=["Looks like you've followed a broken link"],
        nxdomain=False,
        doc_url="https://help.instapage.com/hc/en-us/articles/206596657",
    ),
    Fingerprint(
        service="Strikingly",
        cnames=["s.strikinglydns.com"],
        response_codes=[404],
        body_strings=["But if you're looking to build your own website"],
        nxdomain=False,
        doc_url="https://support.strikingly.com/hc/en-us/articles/215046947",
    ),
    Fingerprint(
        service="Tilda",
        cnames=["tilda.ws"],
        response_codes=[404],
        body_strings=["Domain has been assigned", "Please go to"],
        nxdomain=False,
        doc_url="https://help.tilda.cc/custom-domain",
    ),

    # --- Media / Portfolio ---
    Fingerprint(
        service="SmugMug",
        cnames=["domains.smugmug.com"],
        response_codes=[404],
        body_strings=[""],
        nxdomain=True,
        doc_url="https://help.smugmug.com/en/articles/custom-domain",
    ),
    Fingerprint(
        service="Cargo Collective",
        cnames=["subdomain.cargocollective.com", "cargo.site"],
        response_codes=[404],
        body_strings=["If you're moving your domain away from Cargo"],
        nxdomain=True,
        doc_url="https://support.cargo.site/",
    ),

    # --- Misc ---
    Fingerprint(
        service="Campaign Monitor",
        cnames=["createsend.com", "cmail19.com", "cmail20.com"],
        response_codes=[404],
        body_strings=["Double check the URL", "Trying to access your account?"],
        nxdomain=False,
        doc_url="https://help.campaignmonitor.com/custom-domain-names",
    ),
    Fingerprint(
        service="Agile CRM",
        cnames=["agilecrm.com"],
        response_codes=[404],
        body_strings=["Sorry, this page is no longer available"],
        nxdomain=False,
        doc_url="https://www.agilecrm.com/",
    ),
    Fingerprint(
        service="Pingdom",
        cnames=["stats.pingdom.com"],
        response_codes=[404],
        body_strings=["This public report page has not been activated by the user"],
        nxdomain=False,
        doc_url="https://www.pingdom.com/",
    ),
    Fingerprint(
        service="Desk.com",
        cnames=["desk.com"],
        response_codes=[404],
        body_strings=["Please try again or try Desk.com free"],
        nxdomain=False,
        doc_url="https://www.salesforce.com/products/service-cloud/",
    ),
    Fingerprint(
        service="Tictail",
        cnames=["domains.tictail.com"],
        response_codes=[404],
        body_strings=["Building a brand of your own?", "to target URL: tictail.com"],
        nxdomain=True,
        doc_url="https://tictail.com/",
    ),
    Fingerprint(
        service="UserVoice",
        cnames=["uservoice.com"],
        response_codes=[404],
        body_strings=["This UserVoice subdomain is currently available"],
        nxdomain=False,
        doc_url="https://developer.uservoice.com/docs/",
    ),
    Fingerprint(
        service="GetResponse",
        cnames=["gr8.com"],
        response_codes=[404],
        body_strings=["With GetResponse Landing Pages"],
        nxdomain=False,
        doc_url="https://www.getresponse.com/",
    ),
    Fingerprint(
        service="Wix",
        cnames=["wixdns.net"],
        response_codes=[404],
        body_strings=["Error ConnectYourDomain occurred"],
        nxdomain=False,
        doc_url="https://support.wix.com/en/article/connecting-a-domain-to-wix",
    ),
]


def get_all_fingerprints() -> list[Fingerprint]:
    """Return all known fingerprints."""
    return FINGERPRINTS
